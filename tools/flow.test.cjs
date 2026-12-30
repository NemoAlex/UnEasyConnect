const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");
const path = require("node:path");

// Run the actual demo and dispatch the same clicks as the website buttons.
function demo() {
  let click;
  const panel = { querySelector: () => ({ focus() {} }) };
  const steps = Array.from({ length: 4 }, () => ({
    setAttribute() {},
    querySelector: () => ({}),
    dataset: {},
  }));
  const flow = {
    querySelector: () => panel,
    querySelectorAll: () => steps,
    addEventListener: (_, fn) => { click = fn; },
  };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, "../website/flow.js"), "utf8"), {
    document: { querySelector: () => flow },
  });
  const press = (button) => click({ target: { closest: () => button } });
  const set = (key, textContent) => press({ dataset: { key }, textContent });
  return { panel, set, step: index => press(steps[index]) };
}

function rulesDemo() {
  const { panel, set, step } = demo();
  return (mode, dns, ssh = false) => {
    if (ssh) {
      step(3);
      set("protocol", "SSH 隧道");
      set("login", "私钥");
      assert.match(panel.innerHTML, /SSH 私钥文件/);
      assert.doesNotMatch(panel.innerHTML, /VPN 服务器地址/);
    }
    step(0);
    assert.deepEqual([...panel.innerHTML.matchAll(/data-key="local"[^>]*>([^<]+)/g)].map(m => m[1]),
      ["系统TUN", "SOCKS5共享端口", "SOCKS5独立端口"]);
    set("local", mode);
    const hints = {
      "系统TUN": "需要管理员授权",
      "SOCKS5共享端口": "多个VPN共用一个端口，根据分流规则，自动分发流量。仅支持TCP。",
      "SOCKS5独立端口": "每个VPN单独监听一个端口。支持TCP和UDP。",
    };
    if (!ssh) assert.ok(panel.innerHTML.includes(hints[mode]), mode);
    step(1);
    if (!ssh) set("dns", dns);
    return panel.innerHTML;
  };
}

test("split DNS and TUN route fields follow the active access mode", () => {
  const rules = rulesDemo();
  for (const mode of ["系统TUN", "SOCKS5共享端口", "SOCKS5独立端口"]) {
    for (const dns of ["自动", "手动", "禁用"]) {
      const html = rules(mode, dns);
      assert.equal(html.includes("分域后缀"), mode === "系统TUN" && dns !== "禁用");
      assert.equal(html.includes("排除地址"), mode !== "SOCKS5独立端口");
      assert.equal(html.includes("路由模式"), mode !== "SOCKS5独立端口");
      assert.equal(html.includes("DNS 服务器"), dns === "手动");
      assert.ok(html.includes("域名映射"));
    }
  }
});

test("standalone SSH routes apply to all TCP access modes", () => {
  for (const mode of ["系统TUN", "SOCKS5共享端口", "SOCKS5独立端口"]) {
    const html = rulesDemo()(mode, "", true);
    assert.match(html, /包含目标/);
    assert.doesNotMatch(html, /VPN 服务器下发|DNS 模式/);
  }
});

test("gateway categories select matching login methods and clear unrelated fields", () => {
  const { panel, set, step } = demo();
  step(3);
  assert.doesNotMatch(panel.innerHTML, /TLS|断线自动重连|登录类别|客户端证书<\/dt>/);
  set("protocol", "aTrust");
  assert.match(panel.innerHTML, /手机号短信/);
  assert.doesNotMatch(panel.innerHTML, /飞书|设备 ID/);
  set("category", "第三方登录");
  set("login", "飞书");
  assert.match(panel.innerHTML, /使用飞书扫码/);
  assert.doesNotMatch(panel.innerHTML, /用户名|密码/);
  set("category", "官方客户端");
  assert.doesNotMatch(panel.innerHTML, /认证域|飞书/);
  set("protocol", "天融信 TopSAP");
  assert.match(panel.innerHTML, /短信登录/);
  set("category", "证书");
  set("login", "证书加密码");
  assert.match(panel.innerHTML, /客户端证书/);
  assert.match(panel.innerHTML, /<dt>密码/);
  set("protocol", "SSH 隧道");
  set("login", "SSH Agent");
  assert.doesNotMatch(panel.innerHTML, /登录类别|SSH 密码|SSH 私钥文件|断线自动重连/);
});
