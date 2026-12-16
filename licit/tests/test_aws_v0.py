"""Tests for the Licit AWS install: template shape, user data, bootstrap, bundle, release, deploy flow.

Inferred · Licit aws builder (Claude Opus 5.5), 16 Dec 2026. No AWS and no network:
deploy runs against a fake `aws` runner and a fake fetch.
"""

from __future__ import annotations

import contextlib
import dataclasses
import hashlib
import http.client
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.parse import urlparse

from licit.aws import deploy, package, release

AWS_DIR = Path(deploy.__file__).resolve().parent


def _template() -> dict:
    return json.loads((AWS_DIR / "template.json").read_text(encoding="utf-8"))


def _of_type(t: dict, kind: str) -> dict:
    return {k: v for k, v in t["Resources"].items() if v["Type"] == kind}


EDGE_EXPR = {"Fn::Select": [2, {"Fn::Split": ["/", {"Ref": "AWS::StackId"}]}]}
_SUB_VAR = re.compile(r"\$\{([^}]*)\}")


def _user_data(t: dict) -> tuple[str, dict]:
    inst = next(iter(_of_type(t, "AWS::EC2::Instance").values()))["Properties"]
    script, variables = inst["UserData"]["Fn::Base64"]["Fn::Sub"]
    return script, variables


def _deps(node, names: set[str], local: frozenset = frozenset()) -> set[str]:
    """Resources one value refers to, through Ref, Fn::GetAtt and Fn::Sub."""
    out: set[str] = set()
    if isinstance(node, list):
        for x in node:
            out |= _deps(x, names, local)
    elif isinstance(node, dict):
        for k, v in node.items():
            if k == "Ref":
                if v in names:
                    out.add(v)
            elif k == "Fn::GetAtt":
                target = v[0] if isinstance(v, list) else v.split(".")[0]
                if target in names:
                    out.add(target)
            elif k == "Fn::Sub":
                text, variables = (v, {}) if isinstance(v, str) else (v[0], v[1])
                out |= _deps(variables, names)
                for var in _SUB_VAR.findall(text):
                    if var.startswith("!"):
                        continue
                    base = var.split(".")[0]
                    if base in names and base not in variables:
                        out.add(base)
            else:
                out |= _deps(v, names, local)
    return out


class TemplateTests(unittest.TestCase):
    def setUp(self):
        self.t = _template()

    def test_size_under_inline_limit(self):
        self.assertLess(len((AWS_DIR / "template.json").read_bytes()), 51_200)

    def test_parameters(self):
        p = self.t["Parameters"]
        self.assertEqual(set(p), {"OwnerTokenHash", "ReleaseUrl", "ReleaseSha256", "InstanceType", "LatestAmi"})
        self.assertNotIn("EdgeSecret", p)
        self.assertIn("It is a fingerprint, not a password.", p["OwnerTokenHash"]["Description"])
        self.assertTrue(p["OwnerTokenHash"]["ConstraintDescription"])
        self.assertNotIn("Default", p["OwnerTokenHash"])
        self.assertNotIn("Default", p["ReleaseUrl"])
        self.assertNotIn("Default", p["ReleaseSha256"])
        self.assertEqual(p["InstanceType"]["Default"], "t4g.small")
        self.assertEqual(p["LatestAmi"]["Type"], "AWS::SSM::Parameter::Value<AWS::EC2::Image::Id>")
        self.assertIn("al2023", p["LatestAmi"]["Default"])
        self.assertIn("arm64", p["LatestAmi"]["Default"])

    def test_parameter_patterns(self):
        p = self.t["Parameters"]

        def ok(name, value):
            return re.fullmatch(p[name]["AllowedPattern"].strip("^$"), value) is not None

        good = hashlib.sha256(b"fake owner token").hexdigest()
        self.assertTrue(ok("OwnerTokenHash", good))
        self.assertFalse(ok("OwnerTokenHash", good[:63]))
        self.assertFalse(ok("OwnerTokenHash", good + "0"))
        self.assertFalse(ok("OwnerTokenHash", good.upper()))
        self.assertTrue(ok("ReleaseSha256", good))
        self.assertFalse(ok("ReleaseSha256", good[:63]))
        self.assertTrue(ok("ReleaseUrl", "https://github.com/terraformworks/licit/releases/download/v0.1.0/licit.tar.gz"))
        for bad in ("https://github.com/someone-else/licit/releases/download/v0.1.0/licit.tar.gz",
                    "http://github.com/terraformworks/licit/releases/download/v0.1.0/licit.tar.gz",
                    "https://github.com/terraformworks/licit/releases/download/v0.1.0/x'; rm -rf /",
                    "https://example.com/?https://github.com/terraformworks/licit/releases/download/a"):
            self.assertFalse(ok("ReleaseUrl", bad), bad)

    def test_interface_labels_every_parameter(self):
        iface = self.t["Metadata"]["AWS::CloudFormation::Interface"]
        grouped = [n for g in iface["ParameterGroups"] for n in g["Parameters"]]
        self.assertEqual(sorted(grouped), sorted(self.t["Parameters"]))
        self.assertEqual(set(iface["ParameterLabels"]), set(self.t["Parameters"]))

    def test_no_bucket(self):
        self.assertFalse(_of_type(self.t, "AWS::S3::Bucket"))
        self.assertFalse(_of_type(self.t, "AWS::S3::BucketPolicy"))
        text = json.dumps(self.t).lower()
        self.assertNotIn("s3:", text)
        self.assertNotIn("aws::s3", text)
        self.assertNotIn("bucket", text)

    def _inbound_rules(self) -> list[tuple[str, dict]]:
        """Every inbound rule in the template: (group it opens, rule)."""
        rules = []
        for name, sg in _of_type(self.t, "AWS::EC2::SecurityGroup").items():
            for rule in sg["Properties"].get("SecurityGroupIngress", []):
                rules.append((name, rule))
        for r in _of_type(self.t, "AWS::EC2::SecurityGroupIngress").values():
            p = r["Properties"]
            rules.append((p["GroupId"]["Fn::GetAtt"][0], p))
        return rules

    def test_no_inbound_rule_has_a_cidr_source(self):
        rules = self._inbound_rules()
        self.assertTrue(rules)
        for _group, rule in rules:
            for key in ("CidrIp", "CidrIpv6", "SourcePrefixListId"):
                self.assertNotIn(key, rule)
        text = json.dumps(self.t)
        self.assertNotIn("::/0", text)

    def test_server_only_inbound_rule_is_8080_from_the_link_group(self):
        sgs = _of_type(self.t, "AWS::EC2::SecurityGroup")
        self.assertEqual(set(sgs), {"ServerSecurityGroup", "LinkSecurityGroup"})
        for sg in sgs.values():
            self.assertNotIn("SecurityGroupIngress", sg["Properties"])
            self.assertEqual(sg["Properties"]["VpcId"], {"Ref": "Network"})
        server_rules = [r for g, r in self._inbound_rules() if g == "ServerSecurityGroup"]
        self.assertEqual(len(server_rules), 1)
        rule = server_rules[0]
        self.assertEqual((rule["IpProtocol"], rule["FromPort"], rule["ToPort"]), ("tcp", 8080, 8080))
        self.assertEqual(rule["SourceSecurityGroupId"], {"Fn::GetAtt": ["LinkSecurityGroup", "GroupId"]})
        self.assertFalse([r for g, r in self._inbound_rules() if g == "LinkSecurityGroup"])
        # The link may send only TCP 8080, only to the server's group.
        link_out = sgs["LinkSecurityGroup"]["Properties"]["SecurityGroupEgress"]
        self.assertEqual(len(link_out), 1)
        self.assertEqual((link_out[0]["IpProtocol"], link_out[0]["FromPort"], link_out[0]["ToPort"]),
                         ("tcp", 8080, 8080))
        self.assertEqual(link_out[0]["DestinationSecurityGroupId"],
                         {"Fn::GetAtt": ["ServerSecurityGroup", "GroupId"]})
        self.assertNotIn("CidrIp", link_out[0])
        self.assertFalse(_of_type(self.t, "AWS::EC2::SecurityGroupEgress"))
        # The server keeps outbound access for its downloads.
        server_out = sgs["ServerSecurityGroup"]["Properties"]["SecurityGroupEgress"]
        self.assertEqual(server_out, [{"IpProtocol": "-1", "CidrIp": "0.0.0.0/0",
                                       "Description": "Downloads and updates"}])

    def test_no_elastic_ip_and_no_public_http_address(self):
        self.assertFalse(_of_type(self.t, "AWS::EC2::EIP"))
        self.assertFalse(_of_type(self.t, "AWS::EC2::EIPAssociation"))
        text = json.dumps(self.t)
        self.assertFalse(re.search(r"\bPublicIp\b", text))  # no output or GetAtt of a public address
        self.assertNotIn("ServerAddress", text)
        # No http:// address anywhere: the only scheme in the template is https.
        self.assertNotIn("http://", text)
        self.assertFalse(re.search(r"\b\d{1,3}(\.\d{1,3}){3}:\d+", json.dumps(self.t)))

    def test_own_network_two_zones(self):
        vpcs = _of_type(self.t, "AWS::EC2::VPC")
        self.assertEqual(list(vpcs), ["Network"])
        self.assertEqual(vpcs["Network"]["Properties"]["CidrBlock"], "10.42.0.0/16")
        subnets = _of_type(self.t, "AWS::EC2::Subnet")
        self.assertEqual(set(subnets), {"SubnetA", "SubnetB"})
        zones = []
        for s in subnets.values():
            p = s["Properties"]
            self.assertTrue(p["MapPublicIpOnLaunch"])
            self.assertEqual(p["VpcId"], {"Ref": "Network"})
            az = p["AvailabilityZone"]["Fn::Select"]
            self.assertEqual(az[1], {"Fn::GetAZs": ""})
            zones.append(az[0])
        self.assertEqual(sorted(zones), [0, 1])
        self.assertNotEqual(subnets["SubnetA"]["Properties"]["CidrBlock"],
                            subnets["SubnetB"]["Properties"]["CidrBlock"])
        route = next(iter(_of_type(self.t, "AWS::EC2::Route").values()))
        self.assertEqual(route["Properties"]["DestinationCidrBlock"], "0.0.0.0/0")
        self.assertEqual(route["Properties"]["GatewayId"], {"Ref": "InternetGateway"})
        self.assertEqual(route["DependsOn"], "GatewayAttachment")
        assoc = _of_type(self.t, "AWS::EC2::SubnetRouteTableAssociation")
        self.assertEqual(sorted(a["Properties"]["SubnetId"]["Ref"] for a in assoc.values()),
                         ["SubnetA", "SubnetB"])
        server = self.t["Resources"]["Server"]
        self.assertEqual(server["Properties"]["SubnetId"], {"Ref": "SubnetA"})
        self.assertIn("InternetRoute", server["DependsOn"])
        self.assertEqual(set(self.t["Parameters"]) & {"VpcId", "SubnetId", "SubnetIds"}, set())

    def test_private_link_to_the_server(self):
        links = _of_type(self.t, "AWS::ApiGatewayV2::VpcLink")
        self.assertEqual(list(links), ["Link"])
        lp = links["Link"]["Properties"]
        self.assertEqual(lp["SubnetIds"], [{"Ref": "SubnetA"}, {"Ref": "SubnetB"}])
        self.assertEqual(lp["SecurityGroupIds"], [{"Fn::GetAtt": ["LinkSecurityGroup", "GroupId"]}])
        self.assertEqual(list(_of_type(self.t, "AWS::ServiceDiscovery::HttpNamespace")), ["Namespace"])
        self.assertFalse(_of_type(self.t, "AWS::ServiceDiscovery::PrivateDnsNamespace"))
        svc = _of_type(self.t, "AWS::ServiceDiscovery::Service")
        self.assertEqual(list(svc), ["ConsoleService"])
        self.assertEqual(svc["ConsoleService"]["Properties"]["NamespaceId"], {"Fn::GetAtt": ["Namespace", "Id"]})
        inst = _of_type(self.t, "AWS::ServiceDiscovery::Instance")
        self.assertEqual(list(inst), ["ConsoleInstance"])
        ip = inst["ConsoleInstance"]["Properties"]
        self.assertEqual(ip["ServiceId"], {"Ref": "ConsoleService"})
        self.assertEqual(ip["InstanceAttributes"], {"AWS_INSTANCE_IPV4": {"Fn::GetAtt": ["Server", "PrivateIp"]},
                                                    "AWS_INSTANCE_PORT": "8080"})

    def test_role_has_only_ssm_managed_policy(self):
        roles = _of_type(self.t, "AWS::IAM::Role")
        self.assertEqual(len(roles), 1)
        props = next(iter(roles.values()))["Properties"]
        self.assertEqual(props["ManagedPolicyArns"], [
            {"Fn::Sub": "arn:${AWS::Partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"}])
        self.assertNotIn("Policies", props)
        self.assertFalse(_of_type(self.t, "AWS::IAM::Policy"))
        self.assertFalse(_of_type(self.t, "AWS::IAM::ManagedPolicy"))

    def test_imdsv2_required_hop_limit_one(self):
        lt = next(iter(_of_type(self.t, "AWS::EC2::LaunchTemplate").values()))
        md = lt["Properties"]["LaunchTemplateData"]["MetadataOptions"]
        self.assertEqual(md["HttpTokens"], "required")
        self.assertEqual(md["HttpPutResponseHopLimit"], 1)
        inst = next(iter(_of_type(self.t, "AWS::EC2::Instance").values()))["Properties"]
        self.assertEqual(inst["LaunchTemplate"]["LaunchTemplateId"], {"Ref": "ServerLaunchTemplate"})
        ebs = inst["BlockDeviceMappings"][0]["Ebs"]
        self.assertEqual((ebs["VolumeType"], ebs["VolumeSize"], ebs["Encrypted"]), ("gp3", 20, True))
        self.assertNotIn("KeyName", inst)
        self.assertNotIn("NetworkInterfaces", inst)
        self.assertEqual(inst["SecurityGroupIds"], [{"Fn::GetAtt": ["ServerSecurityGroup", "GroupId"]}])

    def test_integration_is_vpc_link_with_edge_header_from_stack_id(self):
        integ = _of_type(self.t, "AWS::ApiGatewayV2::Integration")
        self.assertEqual(len(integ), 1)
        name, v = next(iter(integ.items()))
        p = v["Properties"]
        self.assertEqual(p["IntegrationType"], "HTTP_PROXY")
        self.assertEqual(p["ConnectionType"], "VPC_LINK")
        self.assertEqual(p["ConnectionId"], {"Ref": "Link"})
        self.assertEqual(p["IntegrationUri"], {"Fn::GetAtt": ["ConsoleService", "Arn"]})
        self.assertEqual(p["IntegrationMethod"], "ANY")
        self.assertEqual(p["PayloadFormatVersion"], "1.0")
        self.assertEqual(p["TimeoutInMillis"], 29000)
        # Only the edge secret. API Gateway refuses any mapping on X-Forwarded-For
        # ("Operations on header x-forwarded-for are restricted"): a real install failed on it
        # on 16 Dec 2026. API Gateway appends the caller's address to that header by itself.
        self.assertEqual(p["RequestParameters"], {"overwrite:header.x-licit-edge": EDGE_EXPR})
        self.assertNotIn("x-forwarded-for", json.dumps(p["RequestParameters"]).lower())
        routes = list(_of_type(self.t, "AWS::ApiGatewayV2::Route").values())
        self.assertEqual([r["Properties"]["RouteKey"] for r in routes], ["$default"])
        self.assertEqual(routes[0]["Properties"]["Target"], {"Fn::Sub": "integrations/${%s}" % name})
        stage = next(iter(_of_type(self.t, "AWS::ApiGatewayV2::Stage").values()))["Properties"]
        self.assertEqual((stage["StageName"], stage["AutoDeploy"]), ("$default", True))
        _script, variables = _user_data(self.t)
        self.assertEqual(variables, {"EdgeSecret": EDGE_EXPR})
        # What the expression picks out of a real-shaped stack id: the UUID at the end.
        arn = "arn:aws:cloudformation:eu-west-1:123456789012:stack/licit/0f1e2d3c-aaaa-bbbb-cccc-1234567890ab"
        self.assertEqual(arn.split("/")[EDGE_EXPR["Fn::Select"][0]], "0f1e2d3c-aaaa-bbbb-cccc-1234567890ab")

    def test_outputs_and_tags(self):
        self.assertEqual(set(self.t["Outputs"]), {"ConsoleUrl", "InstanceId"})
        self.assertEqual(self.t["Outputs"]["ConsoleUrl"]["Value"],
                         {"Fn::Sub": "https://${Api}.execute-api.${AWS::Region}.amazonaws.com"})
        untaggable = {"AWS::IAM::InstanceProfile", "AWS::ApiGatewayV2::Integration",
                      "AWS::ApiGatewayV2::Route", "AWS::EC2::LaunchTemplate",
                      "AWS::EC2::VPCGatewayAttachment", "AWS::EC2::Route",
                      "AWS::EC2::SubnetRouteTableAssociation", "AWS::EC2::SecurityGroupIngress",
                      "AWS::ServiceDiscovery::Instance"}
        for name, r in self.t["Resources"].items():
            if r["Type"] in untaggable:
                continue
            tags = r["Properties"]["Tags"]
            if isinstance(tags, dict):
                self.assertEqual(tags.get("Project"), "licit", name)
            else:
                self.assertIn({"Key": "Project", "Value": "licit"}, tags, name)

    def test_every_sub_variable_resolves(self):
        params = set(self.t["Parameters"])
        resources = set(self.t["Resources"])

        def walk(node):
            if isinstance(node, list):
                for x in node:
                    walk(x)
            elif isinstance(node, dict):
                for k, v in node.items():
                    if k == "Fn::Sub":
                        text, variables = (v, {}) if isinstance(v, str) else (v[0], v[1])
                        for var in _SUB_VAR.findall(text):
                            if var.startswith("!") or var.startswith("AWS::"):
                                continue
                            base = var.split(".")[0]
                            self.assertTrue(var in variables or var in params or base in resources,
                                            f"unknown ${{{var}}}")
                            if var in params:
                                self.assertNotIn(".", var)
                        walk(variables)
                    else:
                        walk(v)

        walk(self.t["Resources"])
        walk(self.t["Outputs"])

    def test_no_dependency_cycle(self):
        res = self.t["Resources"]
        names = set(res)
        graph = {}
        for name, r in res.items():
            deps = _deps(r.get("Properties", {}), names)
            d = r.get("DependsOn", [])
            d = set([d] if isinstance(d, str) else d)
            self.assertLessEqual(d, names, name)
            deps |= d
            graph[name] = deps
        self.assertIn("Api", graph["Server"])
        self.assertIn("InternetRoute", graph["Server"])
        self.assertIn("Server", graph["ConsoleInstance"])
        self.assertLessEqual({"Api", "Link", "ConsoleService"}, graph["ConsoleIntegration"])
        self.assertIn("ConsoleIntegration", graph["DefaultRoute"])
        self.assertLessEqual({"ServerSecurityGroup", "LinkSecurityGroup"}, graph["ServerIngressFromLink"])
        self.assertNotIn("LinkSecurityGroup", graph["ServerSecurityGroup"])
        state: dict[str, int] = {}

        def visit(n, path):
            if state.get(n) == 1:
                self.fail("dependency cycle: " + " -> ".join(path + [n]))
            if state.get(n) == 2:
                return
            state[n] = 1
            for m in sorted(graph[n]):
                visit(m, path + [n])
            state[n] = 2

        for n in sorted(graph):
            visit(n, [])

    def test_user_data_checks_sha_before_unpacking(self):
        script, _ = _user_data(self.t)
        self.assertTrue(script.startswith("#!/bin/bash\n"))
        self.assertIn("/var/log/licit-userdata.log", script)
        for key in ("LICIT_PUBLIC_ORIGIN", "LICIT_EDGE_SECRET", "LICIT_OWNER_TOKEN_SHA256",
                    "LICIT_RELEASE_URL", "LICIT_RELEASE_SHA256"):
            self.assertIn(key + "=", script)
        self.assertIn("LICIT_PUBLIC_ORIGIN='https://${Api}.execute-api.${AWS::Region}.amazonaws.com'", script)
        self.assertIn("chmod 0600 /etc/licit/bootstrap.env", script)
        self.assertIn("curl -fsSL --retry 8 --retry-delay 5", script)
        self.assertNotIn("aws s3", script)
        sha = script.index("sha256sum")
        stop = script.index("exit 1", sha)
        unpack = script.index("tar -xzf")
        self.assertLess(sha, stop)
        self.assertLess(stop, unpack)
        self.assertLess(script.index("curl "), sha)
        self.assertIn("/opt/licit/app.new", script)
        self.assertTrue(script.rstrip().endswith("bash /opt/licit/app.new/licit/aws/bootstrap.sh"))

    @unittest.skipUnless(shutil.which("bash"), "bash not available")
    def test_user_data_bash_syntax(self):
        script, _ = _user_data(self.t)
        filled = _SUB_VAR.sub(lambda m: "fakevalue", script)
        r = subprocess.run(["bash", "-n"], input=filled.encode(), capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr.decode())


class BootstrapTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bash"), "bash not available")
    def test_bash_syntax(self):
        r = subprocess.run(["bash", "-n", str(AWS_DIR / "bootstrap.sh")], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr.decode())

    def test_shape(self):
        s = (AWS_DIR / "bootstrap.sh").read_text()
        for needle in ("python$v-pip", "cryptography==51.0.1", "licit.serve init",
                       "/var/lib/licit/READY", "/var/log/licit-bootstrap.log", "NoNewPrivileges=yes",
                       "ProtectSystem=strict", "PrivateTmp=yes", "Restart=always",
                       "install -m 0640", "-m licit.console", "/etc/licit/bootstrap.env",
                       "v0config.aws_config(", "to_json()", 'SRC" = "$APP.new"', 'SRC" = "$APP"',
                       'unit licit-console licit-front   "-m licit.console"', '"licit-console"'):
            self.assertIn(needle, s)
        for svc in ("licit-broker", "licit-relay", "licit-front", "licit-console"):
            self.assertIn(f"unit {svc}", s)
        self.assertNotIn("aws s3", s)
        self.assertNotIn("LICIT_BUCKET", s)
        self.assertNotIn("cat \"$WORK/config.json\"", s)
        self.assertNotIn("echo \"$LICIT_EDGE_SECRET", s)
        # The config is written before init runs, and init before the services.
        self.assertLess(s.index("v0config.aws_config("), s.index("licit.serve init"))
        self.assertLess(s.index("licit.serve init"), s.index("systemctl daemon-reload"))

    def test_services_can_enter_the_code_folder(self):
        # The first real install (16 Dec 2026) died with "CHDIR ... Permission denied":
        # the user data ran under umask 077, so /opt/licit was 0700.
        s = (AWS_DIR / "bootstrap.sh").read_text()
        self.assertIn("chmod 0755 /opt /opt/licit", s)
        self.assertLess(s.index("chmod 0755 /opt /opt/licit"), s.index("systemctl daemon-reload"))
        t = json.loads((AWS_DIR / "template.json").read_text())
        ud = json.dumps(t["Resources"]["Server"]["Properties"]["UserData"])
        self.assertLess(ud.index("umask 022"), ud.index("mkdir -p /opt/licit/app.new"))

    def test_ready_is_written_only_after_the_console_answers(self):
        s = (AWS_DIR / "bootstrap.sh").read_text()
        self.assertLess(s.index("127.0.0.1:8080/healthz"), s.index(">/var/lib/licit/READY"))

    def test_config_snippet_builds_a_valid_config(self):
        s = (AWS_DIR / "bootstrap.sh").read_text()
        snippet = s[s.index("<<'PY'\n") + len("<<'PY'\n"):s.index("\nPY\n")]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "config.json"
            env = {"LICIT_PUBLIC_ORIGIN": "https://fakeapi.execute-api.eu-west-1.amazonaws.com",
                   "LICIT_EDGE_SECRET": "-".join(["fake", "edge", "value", "for", "tests"]),
                   "LICIT_OWNER_TOKEN_SHA256": "ab" * 32,
                   "PATH": os.environ.get("PATH", "")}
            r = subprocess.run([sys.executable, "-", str(out)], input=snippet.encode(), env=env,
                               cwd=str(package.GATEWAY_ROOT), capture_output=True)
            self.assertEqual(r.returncode, 0, r.stderr.decode())
            self.assertEqual(r.stdout, b"")
            cfg = json.loads(out.read_text())
        self.assertEqual(cfg["mode"], "aws")
        self.assertEqual(cfg["public_origin"], env["LICIT_PUBLIC_ORIGIN"])
        self.assertEqual(cfg["edge_secret"], env["LICIT_EDGE_SECRET"])
        self.assertEqual(cfg["owner_token_sha256"], "ab" * 32)


class PackageTests(unittest.TestCase):
    def test_bundle_layout(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = package.build(Path(tmp) / "licit.tar.gz")
            again = package.build(Path(tmp) / "again.tar.gz")
            self.assertEqual(path.read_bytes(), again.read_bytes())
            self.assertEqual(package.sha256(path), hashlib.sha256(path.read_bytes()).hexdigest())
            with tarfile.open(path) as tar:
                members = tar.getmembers()
            raw = path.read_bytes()
        names = [m.name for m in members]
        self.assertEqual(names, sorted(names))
        self.assertTrue(all(m.mtime == 0 and m.uid == 0 and m.gid == 0 and m.uname == "root"
                            and m.gname == "root" and m.mode == 0o644 and m.isfile() for m in members))
        self.assertEqual(raw[4:8], b"\x00\x00\x00\x00")  # gzip header mtime
        self.assertIn("licit/serve.py", names)
        self.assertIn("licit/v0config.py", names)
        self.assertIn("licit/aws/bootstrap.sh", names)
        self.assertIn("core/__init__.py", names)
        self.assertIn("connectors/__init__.py", names)
        self.assertEqual({n.split("/")[0] for n in names}, {"core", "connectors", "trial", "licit"})
        for n in names:
            parts = n.split("/")
            self.assertNotIn("tests", parts, n)
            self.assertNotIn("__pycache__", parts, n)
            self.assertFalse(n.endswith(".pyc"), n)
            self.assertFalse(parts[-1].startswith("test_"), n)


@unittest.skipUnless(shutil.which("git"), "needs git")
class PackageSecretTests(unittest.TestCase):
    """A stray key, token or database in a working folder never ships (review F-08)."""

    def tree(self, tmp: str) -> Path:
        root = Path(tmp)
        for folder in package.FOLDERS:
            (root / folder).mkdir()
            (root / folder / "__init__.py").write_text("# stand-in\n")
        env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp, "GIT_CONFIG_NOSYSTEM": "1"}
        subprocess.run(["git", "init", "-q", str(root)], check=True, env=env)
        subprocess.run(["git", "-C", str(root), "add", "."], check=True, env=env)
        self.git_env = env
        return root

    def test_untracked_files_are_left_out(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = self.tree(tmp)
            (root / "licit" / ".env").write_text("FAKE=1\n")
            (root / "licit" / "local").mkdir()
            (root / "licit" / "local" / "broker.key").write_bytes(b"fake")
            (root / "licit" / "local" / "front.sqlite").write_bytes(b"fake")
            (root / "licit" / "local" / "gh.sealed").write_bytes(b"fake")
            (root / "licit" / "stray.py").write_text("# not tracked\n")
            path = package.build(Path(tmp) / "out" / "licit.tar.gz", root=root)
            with tarfile.open(path) as tar:
                names = sorted(m.name for m in tar.getmembers())
        self.assertEqual(names, sorted(f"{f}/__init__.py" for f in package.FOLDERS))

    def test_a_tracked_secret_stops_the_build(self):
        for rel in ("licit/sub/broker.key", "licit/.env", "core/front.sqlite", "licit/x.token",
                    "licit/config.json", "licit/relay/vendors.local.json", "licit/data.bin"):
            with tempfile.TemporaryDirectory() as tmp:
                root = self.tree(tmp)
                f = root / rel
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_bytes(b"fake")
                subprocess.run(["git", "-C", str(root), "add", "-f", rel], check=True, env=self.git_env)
                with self.assertRaises(package.PackageError, msg=rel):
                    package.build(Path(tmp) / "licit.tar.gz", root=root)
                self.assertFalse((Path(tmp) / "licit.tar.gz").exists())

    def test_a_folder_that_is_not_a_checkout_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder in package.FOLDERS:
                (root / folder).mkdir()
                (root / folder / "__init__.py").write_text("# stand-in\n")
            with self.assertRaises(package.PackageError):
                package.files(root)


class ReleaseTests(unittest.TestCase):
    def test_release_template_matches_bundle_and_is_reproducible(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(release.main(["--version", "v0.1.0", "--out", a]), 0)
            r2 = release.build("v0.1.0", b)
            bundle = Path(a) / "licit.tar.gz"
            digest = hashlib.sha256(bundle.read_bytes()).hexdigest()
            self.assertEqual(r2["sha256"], digest)
            self.assertEqual(bundle.read_bytes(), Path(r2["bundle"]).read_bytes())
            text = (Path(a) / "licit-template.json").read_text(encoding="utf-8")
            self.assertEqual(text, Path(r2["template"]).read_text(encoding="utf-8"))
        printed = out.getvalue()
        self.assertIn(digest, printed)
        self.assertIn("licit.tar.gz", printed)
        self.assertIn("licit-template.json", printed)
        self.assertLess(len(text.encode()), 51_200)
        t = json.loads(text)
        p = t["Parameters"]
        url = "https://github.com/terraformworks/licit/releases/download/v0.1.0/licit.tar.gz"
        self.assertEqual(p["ReleaseUrl"]["Default"], url)
        self.assertEqual(p["ReleaseSha256"]["Default"], digest)
        self.assertTrue(re.fullmatch(p["ReleaseUrl"]["AllowedPattern"].strip("^$"), url))
        self.assertTrue(re.fullmatch(p["ReleaseSha256"]["AllowedPattern"].strip("^$"), digest))
        self.assertNotIn("Default", p["OwnerTokenHash"])
        # Apart from the two defaults, it is the repository template.
        del p["ReleaseUrl"]["Default"], p["ReleaseSha256"]["Default"]
        self.assertEqual(t, _template())

    def test_release_refuses_bad_version(self):
        with self.assertRaises(ValueError):
            release.stamped_template("latest", "ab" * 32)
        with self.assertRaises(ValueError):
            release.stamped_template("v0.1.0", "AB" * 32)


class HealthzCorsTests(unittest.TestCase):
    def test_healthz_allows_any_origin_and_nothing_else_does(self):
        from licit import v0config
        from licit.console.app import Console, ConsoleServer

        with tempfile.TemporaryDirectory() as tmp:
            cfg = dataclasses.replace(v0config.dev_config(tmp, console_port=0), mode="aws",
                                      edge_secret="fake-edge-secret",
                                      public_origin="https://licit.example.test")
            server = ConsoleServer(Console(cfg, static_dir=Path(tmp)), ("127.0.0.1", 0))
            threading.Thread(target=server.serve_forever, daemon=True).start()
            try:
                conn = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=5)
                conn.request("GET", "/healthz", headers={"Origin": "https://setup.example.test"})
                resp = conn.getresponse()
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read()), {"ok": True})
                self.assertEqual(resp.getheader("Access-Control-Allow-Origin"), "*")
                conn.request("GET", "/api/state")
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.status, 403)
                self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))
                conn.close()
            finally:
                server.shutdown()
                server.server_close()
                server.console.close()


# ------------------------------------------------------------- fake aws

CONSOLE = "https://fake-api-id.execute-api.eu-west-1.amazonaws.com"
ACCOUNT = "123456789012"


class FakeAws:
    def __init__(self, *, exists=False, fail=False):
        self.calls: list[list[str]] = []
        self.created = exists
        self.fail = fail
        self.polls = 0
        self.deleted = False

    def _stack(self, status):
        return {"Stacks": [{"StackName": "licit", "StackStatus": status, "Outputs": [
            {"OutputKey": "ConsoleUrl", "OutputValue": CONSOLE + "/"},
            {"OutputKey": "InstanceId", "OutputValue": "i-0fake"}]}]}

    def __call__(self, args, *, input=None):
        self.calls.append(list(args))
        cmd = args[:2]
        if cmd == ["sts", "get-caller-identity"]:
            return 0, json.dumps({"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:user/fake"}), ""
        if cmd == ["configure", "list-profiles"]:
            return 0, "default\nwork\n", ""
        if cmd == ["cloudformation", "describe-stacks"]:
            if not self.created or self.deleted:
                return 255, "", "An error occurred (ValidationError): Stack with id licit does not exist"
            self.polls += 1
            if self.fail:
                return 0, json.dumps(self._stack("ROLLBACK_COMPLETE" if self.polls > 1 else "CREATE_IN_PROGRESS")), ""
            return 0, json.dumps(self._stack("CREATE_COMPLETE" if self.polls > 2 else "CREATE_IN_PROGRESS")), ""
        if cmd == ["cloudformation", "create-stack"]:
            self.created = True
            return 0, json.dumps({"StackId": f"arn:aws:cloudformation:eu-west-1:{ACCOUNT}:stack/licit/x"}), ""
        if cmd == ["cloudformation", "describe-stack-events"]:
            evs = [{"EventId": "1", "LogicalResourceId": "licit", "ResourceType": "AWS::CloudFormation::Stack",
                    "ResourceStatus": "CREATE_IN_PROGRESS"},
                   {"EventId": "2", "LogicalResourceId": "Server", "ResourceType": "AWS::EC2::Instance",
                    "ResourceStatus": "CREATE_IN_PROGRESS"}]
            if self.fail:
                evs.append({"EventId": "3", "LogicalResourceId": "Server", "ResourceType": "AWS::EC2::Instance",
                            "ResourceStatus": "CREATE_FAILED",
                            "ResourceStatusReason": f"t4g.small is not supported in account {ACCOUNT}"})
            return 0, json.dumps({"StackEvents": list(reversed(evs))}), ""
        if cmd == ["cloudformation", "delete-stack"]:
            self.deleted = True
            return 0, "", ""
        return 1, "", f"unexpected call {args[:2]}"


def _healthy(url, timeout):
    assert url == CONSOLE + "/healthz", url
    return 200, b'{"ok": true}'


class DeployTests(unittest.TestCase):
    def test_create_walks_the_sequence(self):
        aws = FakeAws()
        events = []
        result = deploy.create("work", "eu-west-1", on_event=events.append, runner=aws,
                               fetch=_healthy, sleep=lambda s: None)
        verbs = [c[:2] for c in aws.calls]
        self.assertEqual(verbs[0], ["cloudformation", "describe-stacks"])
        self.assertEqual(verbs.count(["cloudformation", "create-stack"]), 1)
        self.assertEqual({c[0] for c in aws.calls}, {"cloudformation"})
        create_args = aws.calls[verbs.index(["cloudformation", "create-stack"])]
        self.assertIn("CAPABILITY_IAM", create_args)
        i = create_args.index("--template-url")
        self.assertEqual(create_args[i + 1], deploy.PUBLISHED_TEMPLATE_URL)
        self.assertEqual(deploy.PUBLISHED_TEMPLATE_URL,
                         "https://licit-install.s3.ap-southeast-2.amazonaws.com/licit-template.json")
        self.assertNotIn("--template-body", create_args)

        self.assertEqual(result["console_url"], CONSOLE)
        self.assertEqual(result["stack_name"], "licit")
        prefix = CONSOLE + "/#/claim?token="
        self.assertTrue(result["owner_link"].startswith(prefix))
        token = result["owner_link"][len(prefix):]
        self.assertGreaterEqual(len(token), 40)

        params = [a for a in create_args if a.startswith("ParameterKey=")]
        self.assertEqual(params, [
            "ParameterKey=OwnerTokenHash,ParameterValue=" + hashlib.sha256(token.encode()).hexdigest(),
            "ParameterKey=InstanceType,ParameterValue=t4g.small",
        ])
        everything = json.dumps(aws.calls)
        self.assertNotIn(token, everything)
        self.assertNotIn("EdgeSecret", everything)
        self.assertNotIn("bucket", everything.lower().replace("licit-install.s3", ""))
        self.assertNotIn(["s3", "cp"], verbs)

        dumped = json.dumps(events)
        self.assertNotIn(token, dumped)
        self.assertNotIn(ACCOUNT, dumped)
        self.assertNotIn("bucket", dumped.lower())
        self.assertTrue(events[-1]["done"])
        self.assertTrue(all(set(e) == {"step", "detail", "done"} for e in events))
        self.assertIn("Creating the server…", [e["detail"] for e in events])
        self.assertEqual(urlparse(result["console_url"]).scheme, "https")

    def test_create_takes_another_template_url(self):
        aws = FakeAws()
        url = "https://fake-bucket.s3.eu-west-1.amazonaws.com/licit-template.json"
        deploy.create("work", "eu-west-1", runner=aws, fetch=_healthy, sleep=lambda s: None,
                      template_url=url, instance_type="t4g.medium")
        args = next(c for c in aws.calls if c[:2] == ["cloudformation", "create-stack"])
        self.assertEqual(args[args.index("--template-url") + 1], url)
        self.assertIn("ParameterKey=InstanceType,ParameterValue=t4g.medium", args)
        with self.assertRaises(deploy.DeployError):
            deploy.create("work", "eu-west-1", runner=FakeAws(), fetch=_healthy,
                          sleep=lambda s: None, template_url="http://plain.example.test/t.json")

    def test_create_refuses_existing_stack(self):
        aws = FakeAws(exists=True)
        with self.assertRaises(deploy.DeployError):
            deploy.create("work", "eu-west-1", runner=aws, fetch=_healthy, sleep=lambda s: None)
        self.assertNotIn(["cloudformation", "create-stack"], [c[:2] for c in aws.calls])

    def test_rollback_names_first_failure_and_masks_account(self):
        aws = FakeAws(fail=True)
        events = []
        with self.assertRaises(deploy.DeployError) as ctx:
            deploy.create("work", "eu-west-1", on_event=events.append, runner=aws,
                          fetch=_healthy, sleep=lambda s: None)
        msg = str(ctx.exception)
        self.assertIn("the server", msg)
        self.assertIn("not supported", msg)
        self.assertNotIn(ACCOUNT, msg)
        self.assertIn("9012", msg)

    def test_health_timeout(self):
        aws = FakeAws()
        with self.assertRaises(deploy.DeployError) as ctx:
            deploy.create("work", "eu-west-1", runner=aws, fetch=lambda u, t: (0, b""),
                          sleep=lambda s: None)
        self.assertIn("10 minutes", str(ctx.exception))

    def test_plan_masks_account(self):
        aws = FakeAws()
        p = deploy.plan("work", "eu-west-1", runner=aws)
        self.assertEqual(p["account_hint"], "9012")
        self.assertNotIn(ACCOUNT, json.dumps(p))
        self.assertFalse(p["already_exists"])
        self.assertAlmostEqual(p["monthly_usd"], 20.0, delta=1)
        self.assertTrue(all(r["type"] and r["why"] for r in p["resources"]))
        self.assertNotIn("bucket", json.dumps(p["resources"]).lower())
        words = json.dumps(p["resources"]) + p["cost_note"]
        self.assertNotIn("Elastic IP", words)
        self.assertNotIn("fixed address", words)
        self.assertIn("VPC link", words)
        self.assertIn("No port is open to the internet", words)
        self.assertEqual({tuple(c[:2]) for c in aws.calls},
                         {("sts", "get-caller-identity"), ("cloudformation", "describe-stacks")})

    def test_every_template_piece_has_plain_words(self):
        self.assertEqual(set(deploy._PIECES), set(_template()["Resources"]))

    def test_list_profiles(self):
        self.assertEqual(deploy.list_profiles(runner=FakeAws()), ["default", "work"])

    def test_status_and_destroy(self):
        aws = FakeAws(exists=True)
        aws.polls = 5
        s = deploy.status("work", "eu-west-1", runner=aws, fetch=_healthy)
        self.assertTrue(s["exists"] and s["healthy"])
        self.assertEqual(s["console_url"], CONSOLE)
        events = []
        r = deploy.destroy("work", "eu-west-1", runner=aws, on_event=events.append, sleep=lambda s: None)
        self.assertTrue(r["removed"])
        verbs = [c[:2] for c in aws.calls]
        self.assertIn(["cloudformation", "delete-stack"], verbs)
        self.assertEqual({c[0] for c in aws.calls}, {"cloudformation"})
        self.assertNotIn("bucket", json.dumps(events).lower())
        self.assertNotIn("bucket", s)
        self.assertTrue(events[-1]["done"])

    def test_default_runner_adds_profile_region_output(self):
        seen = {}

        def fake_run(cmd, **kw):
            seen["cmd"] = cmd

            class P:
                returncode, stdout, stderr = 0, b"{}", b""
            return P()

        orig = deploy.subprocess.run
        deploy.subprocess.run = fake_run
        try:
            deploy.make_runner("work", "eu-west-1")(["sts", "get-caller-identity"])
        finally:
            deploy.subprocess.run = orig
        self.assertEqual(seen["cmd"], ["aws", "sts", "get-caller-identity", "--profile", "work",
                                       "--region", "eu-west-1", "--output", "json"])


if __name__ == "__main__":
    unittest.main()
