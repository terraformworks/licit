(function () {
  "use strict";
  var parts = location.pathname.split("/");
  var TOKEN = parts[2] || "";
  var STEPS = ["Welcome", "Account", "Plan", "Create", "Done"];
  var view = document.getElementById("view");
  var strip = document.getElementById("strip");
  var state = { profile: "", region: "ap-southeast-2", plan: null, profiles: null, timer: null };
  var REGIONS = ["ap-southeast-2", "ap-south-1", "ap-southeast-1", "ap-northeast-1", "eu-west-1", "eu-west-2", "eu-central-1", "us-east-1", "us-east-2", "us-west-2", "ca-central-1", "sa-east-1"];

  function el(tag, text, cls) {
    var e = document.createElement(tag);
    if (text != null) e.textContent = text;
    if (cls) e.className = cls;
    return e;
  }
  function api(method, path, body) {
    var opt = { method: method, headers: { "x-licit-setup": TOKEN }, cache: "no-store", referrerPolicy: "no-referrer" };
    if (body) { opt.body = JSON.stringify(body); opt.headers["content-type"] = "application/json"; }
    return fetch("/api/" + path, opt).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) throw new Error(j.error || "Something went wrong.");
        return j;
      });
    });
  }
  function button(text, fn, cls) {
    var b = el("button", text, cls);
    b.type = "button";
    b.addEventListener("click", fn);
    return b;
  }
  function draw(step, nodes) {
    if (state.timer) { clearTimeout(state.timer); state.timer = null; }
    strip.textContent = "";
    STEPS.forEach(function (s, i) {
      strip.appendChild(el("li", s, i === step ? "on" : i < step ? "past" : ""));
    });
    view.textContent = "";
    nodes.forEach(function (n) { view.appendChild(n); });
    var h = view.querySelector("h2");
    if (h) { h.tabIndex = -1; h.focus(); }
  }

  function welcome() {
    draw(0, [
      el("h2", "Welcome"),
      el("p", "One connection between your AI agents and all your tools. Your keys stay in your own vault."),
      el("p", "This sets up your own Licit in your own AWS account. Nobody else can reach it."),
      button("Start", account, "primary")
    ]);
  }

  function account() {
    var box = el("div");
    draw(1, [el("h2", "Choose your AWS account"), box]);
    box.appendChild(el("p", "Loading profiles…", "mute"));
    api("GET", "profiles").then(function (r) {
      box.textContent = "";
      state.profiles = r;
      if (!r.aws_module) box.appendChild(el("p", r.note || "The AWS part of Licit is not installed yet.", "err"));
      if (!r.aws_cli) {
        box.appendChild(el("p", "The AWS command-line tool is not installed on this computer.", "err"));
        box.appendChild(el("p", "Install it from the AWS website (search for \"install AWS CLI\"), then run \"aws configure sso\" or \"aws configure\" in a terminal to sign in. Then reload this page."));
        return;
      }
      if (!r.profiles.length) {
        box.appendChild(el("p", "No AWS sign-in found on this computer. Run \"aws configure sso\" or \"aws configure\" in a terminal, then reload this page.", "err"));
        return;
      }
      var l1 = el("label", "AWS profile"); l1.htmlFor = "profile";
      var sel = el("select"); sel.id = "profile";
      r.profiles.forEach(function (p) {
        var o = el("option", p); o.value = p; if (p === state.profile) o.selected = true; sel.appendChild(o);
      });
      var l2 = el("label", "Region"); l2.htmlFor = "region";
      var reg = el("input"); reg.type = "text"; reg.id = "region"; reg.value = state.region;
      reg.setAttribute("list", "regions"); reg.autocomplete = "off"; reg.spellcheck = false;
      var dl = el("datalist"); dl.id = "regions";
      REGIONS.forEach(function (x) { var o = el("option"); o.value = x; dl.appendChild(o); });
      var msg = el("p", "", "err");
      box.appendChild(l1); box.appendChild(sel); box.appendChild(l2); box.appendChild(reg); box.appendChild(dl);
      box.appendChild(el("p", "Licit uses the AWS sign-in already on this computer. It never asks for or stores AWS keys.", "mute"));
      box.appendChild(msg);
      var go = button("See what will be created", function () {
        state.profile = sel.value; state.region = reg.value.trim();
        if (!state.region) { msg.textContent = "Enter a region."; return; }
        go.disabled = true; msg.textContent = "";
        showPlan(function (e) { go.disabled = false; msg.textContent = e.message; });
      }, "primary");
      box.appendChild(go);
    }).catch(function (e) { box.textContent = ""; box.appendChild(el("p", e.message, "err")); });
  }

  function showPlan(onerr) {
    api("POST", "plan", { profile: state.profile, region: state.region }).then(function (p) {
      state.plan = p; planView();
    }).catch(onerr);
  }

  function planView() {
    var p = state.plan, n = [el("h2", "What will be created")];
    n.push(el("p", "Account ending " + (p.account_hint || "????") + ", region " + p.region + ".", "mute"));
    var ul = el("ul", null, "res");
    (p.resources || []).forEach(function (r) {
      var li = el("li"); li.appendChild(el("strong", r.type)); li.appendChild(el("span", r.why)); ul.appendChild(li);
    });
    n.push(ul);
    n.push(el("p", "About $" + Number(p.monthly_usd || 0).toFixed(2) + " a month", "cost"));
    n.push(el("p", "Honest limits: one small server in one region. Read-only tools only. Sign-in is email and password. A key you paste passes through the console on its way to your vault; it is never stored anywhere else.", "mute"));
    var msg = el("p", "", "err"); n.push(msg);
    if (p.already_exists) {
      n.push(el("p", "A Licit already exists in this account and region."));
      n.push(button("Open my Licit", function () { openExisting(msg); }, "primary"));
      n.push(button("Remove it", removeView));
    } else {
      n.push(button("Create my Licit", create, "primary big"));
    }
    n.push(button("Back", account));
    draw(2, n);
  }

  function openExisting(msg) {
    api("POST", "status", { profile: state.profile, region: state.region }).then(function (s) {
      var u = s.console_url;
      if (typeof u === "string" && /^https:\/\//.test(u)) window.open(u, "_blank", "noopener");
      else msg.textContent = "Licit is there but is not answering yet. Try again in a minute.";
    }).catch(function (e) { msg.textContent = e.message; });
  }

  function removeView() {
    var msg = el("p", "", "err");
    var l = el("label", "Type licit to confirm"); l.htmlFor = "cn";
    var inp = el("input"); inp.type = "text"; inp.id = "cn"; inp.autocomplete = "off";
    draw(3, [el("h2", "Remove your Licit"),
      el("p", "This deletes the server and its address from your AWS account. Your vault goes with them."),
      l, inp, msg,
      button("Remove it", function () {
        api("POST", "destroy", { profile: state.profile, region: state.region, confirm_name: inp.value.trim() })
          .then(function (r) { run(r.job, "Removing…", false); })
          .catch(function (e) { msg.textContent = e.message; });
      }, "primary"),
      button("Back", planView)]);
  }

  function create() {
    api("POST", "create", { profile: state.profile, region: state.region, confirm: true })
      .then(function (r) { run(r.job, "Creating your Licit…", true); })
      .catch(function (e) {
        draw(3, [el("h2", "Could not start"), el("p", e.message, "err"), button("Try again", planView, "primary")]);
      });
  }

  function run(job, title, creating) {
    var log = el("ul", null, "log");
    var note = el("p", creating ? "This takes about five minutes. Keep this page open." : "This takes a few minutes.", "mute");
    var shown = 0;
    draw(3, [el("h2", title), note, log]);
    function poll() {
      api("GET", "job/" + encodeURIComponent(job)).then(function (j) {
        for (; shown < j.events.length; shown++) {
          var ev = j.events[shown];
          var li = el("li", ev.step + (ev.detail ? ": " + ev.detail : ""), ev.done ? "done" : "");
          log.appendChild(li); li.scrollIntoView({ block: "nearest" });
        }
        if (j.state === "running") { state.timer = setTimeout(poll, 1500); }
        else if (j.state === "done") { creating ? done(j.result || {}) : removed(); }
        else failed(j.error, creating);
      }).catch(function () { state.timer = setTimeout(poll, 3000); });
    }
    poll();
  }

  function done(res) {
    var n = [el("h2", "Your Licit is ready.")];
    var link = res.owner_link;
    if (typeof link === "string" && /^https:\/\//.test(link)) {
      var a = el("a", "Open my Licit", "btn primary big");
      a.href = link; a.target = "_blank"; a.rel = "noopener noreferrer";
      n.push(a);
      n.push(el("p", res.console_url || "", "url"));
      n.push(el("p", "That link works once. It sets your password."));
    } else {
      n.push(el("p", "It was created, but no sign-in link came back. Use \"Remove what was created\" and try again.", "err"));
    }
    draw(4, n);
  }

  function removed() {
    draw(4, [el("h2", "Removed"), el("p", "Everything Licit made in your AWS account is gone."), button("Start over", welcome, "primary")]);
  }

  function failed(error, creating) {
    var n = [el("h2", "That did not work"), el("p", error || "Something went wrong.", "err"),
      button("Try again", planView, "primary")];
    if (creating) n.push(button("Remove what was created", removeView));
    draw(3, n);
  }

  welcome();
})();
