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
  return (mode, dns) => {
    press(steps[0]);
    set("local", mode);
    press(steps[1]);
    set("dns", dns);
    return panel.innerHTML;
  };
}

test("split DNS and TUN route fields follow the active access mode", () => {
  const rules = demo();
  for (const mode of ["系统 TUN", "独立 SOCKS5", "统一 SOCKS5"]) {
    for (const dns of ["自动", "手动", "禁用"]) {
      const html = rules(mode, dns);
      assert.equal(html.includes("分域后缀"), mode === "系统 TUN" && dns !== "禁用");
      assert.equal(html.includes("排除地址"), mode !== "独立 SOCKS5");
      assert.equal(html.includes("路由模式"), mode !== "独立 SOCKS5");
      assert.equal(html.includes("DNS 服务器"), dns === "手动");
      assert.ok(html.includes("域名映射"));
    }
  }
});
