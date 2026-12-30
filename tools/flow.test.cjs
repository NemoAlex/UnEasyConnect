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
  return (mode, dns, ssh = false) => {
    if (ssh) {
      press(steps[3]);
      set("protocol", "SSH 隧道");
      set("login", "私钥");
      assert.match(panel.innerHTML, /SSH 私钥文件/);
      assert.doesNotMatch(panel.innerHTML, /VPN 服务器地址/);
    }
    press(steps[0]);
    assert.deepEqual([...panel.innerHTML.matchAll(/data-key="local"[^>]*>([^<]+)/g)].map(m => m[1]),
      ["系统TUN", "SOCKS5共享端口", "SOCKS5独立端口"]);
    set("local", mode);
    const hints = {
      "系统TUN": "需要管理员授权",
      "SOCKS5共享端口": "多个VPN共用一个端口，根据分流规则，自动分发流量。仅支持TCP。",
      "SOCKS5独立端口": "每个VPN单独监听一个端口。支持TCP和UDP。",
    };
    if (!ssh) assert.ok(panel.innerHTML.includes(hints[mode]), mode);
    press(steps[1]);
    if (!ssh) set("dns", dns);
    return panel.innerHTML;
  };
}

test("split DNS and TUN route fields follow the active access mode", () => {
  const rules = demo();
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
    const html = demo()(mode, "", true);
    assert.match(html, /包含目标/);
    assert.doesNotMatch(html, /VPN 服务器下发|DNS 模式/);
  }
});
