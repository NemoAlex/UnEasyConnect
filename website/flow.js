const flow = document.querySelector("#flow");
const nodes = flow.querySelectorAll(".steps button");
const panel = flow.querySelector(".settings");
const state = {
  local: "系统 TUN",
  route: "网关下发",
  dns: "自动",
  outbound: "直连",
  protocol: "EasyConnect",
  login: "账号密码",
  reconnect: "开启",
  verify: "开启",
};
let step = 0;

function choices(title, key, options) {
  return `<fieldset><legend>${title}</legend><div class="options">${options
    .map((option) => `<button data-key="${key}" aria-pressed="${state[key] === option}">${option}</button>`)
    .join("")}</div></fieldset>`;
}

function examples(rows) {
  return `<dl>${rows.map(([name, value]) => `<div><dt>${name}</dt><dd>${value}</dd></div>`).join("")}</dl>`;
}

function localSettings() {
  return (
    choices("本机接入模式", "local", ["系统 TUN", "SOCKS5"]) +
    (state.local === "系统 TUN"
      ? "<p>应用无需设置代理，系统按路由规则转发流量。桌面版连接时请按系统提示授权，最后一条 TUN 连接结束后，辅助进程会自动退出。</p>"
      : "<p>把浏览器或其他应用的代理指向本地监听地址。端口填 0 可自动分配。</p>" +
        examples([["本地监听地址", "127.0.0.1:1081"]]))
  );
}

function rulesSettings() {
  const tun = state.local === "系统 TUN";
  const fields = [];
  if (tun) {
    if (state.route === "自定义") fields.push(["包含网段", "10.20.0.0/16"]);
    fields.push(["排除地址", "10.20.0.9"]);
  }
  if (state.dns === "手动") fields.push(["DNS 服务器", "10.20.0.53"]);
  if (tun && state.dns !== "禁用") fields.push(["分域后缀", "internal.example"]);
  fields.push(["域名映射", "app.internal.example=10.20.0.8"]);
  return (
    (tun ? choices("路由模式", "route", ["网关下发", "全局代理", "自定义"]) : "") +
    choices("DNS 模式", "dns", ["自动", "手动", "禁用"]) +
    examples(fields)
  );
}

function outboundSettings() {
  const fields = [["连接超时", "15 秒"]];
  if (state.outbound === "SSH 隧道") {
    fields.push(["SSH 主机", "vpn-exit"], ["SSH 配置文件", "~/.ssh/config"], ["SSH 可执行文件", "ssh"]);
  } else if (state.outbound === "SOCKS5 代理") {
    fields.push(
      ["代理主机", "proxy.example.com"],
      ["代理端口", "1080"],
      ["代理用户名", "可选"],
      ["代理密码", "可选，与用户名同时填写"]
    );
  }
  return choices("如何连接 VPN 服务器", "outbound", ["直连", "SOCKS5 代理", "SSH 隧道"]) + examples(fields);
}

function gatewaySettings() {
  const easy = state.protocol === "EasyConnect";
  const atrust = state.protocol === "aTrust";
  const sms = atrust && state.login === "手机号短信";
  const browser = atrust && ["CAS", "HTTPS OAuth2"].includes(state.login);
  const fields = [["网关地址", "https://vpn.example.com"]];
  if (sms) fields.push(["手机号", "138****5678"]);
  else if (!browser) fields.push(["用户名", "demo"], ["密码", "••••••••"]);
  if (easy) fields.push(["TOTP 密钥", "Base32 或 otpauth://totp/ 链接"], ["客户端证书", "client.pem"], ["证书私钥", "client.key"]);
  else if (state.protocol === "aTrust") fields.push(["TOTP 密钥", "Base32 或 otpauth://totp/ 链接"], ["认证域", "留空自动获取"], ["设备 ID", "留空自动生成并复用"]);
  else fields.push(["设备 ID", "留空自动生成"]);
  if (state.verify === "开启") fields.push(["CA 证书路径", "ca.pem"]);
  return (
    choices("VPN 协议", "protocol", ["EasyConnect", "aTrust", "天融信 TopSAP"]) +
    (atrust ? choices("登录方式", "login", ["账号密码", "手机号短信", "CAS", "HTTPS OAuth2"]) : "") +
    (sms || browser ? "" : choices("断线自动重连", "reconnect", ["开启", "关闭"])) +
    choices("TLS 证书验证（YAML）", "verify", ["开启", "关闭"]) +
    examples(fields)
  );
}

function showStep() {
  const tun = state.local === "系统 TUN";
  const rules = tun ? (state.route === "自定义" ? "自定义路由" : state.route) : "DNS 与映射";
  nodes[1].querySelector("strong").textContent = tun ? "分流规则" : "域名解析";
  const summary = [state.local, rules, state.outbound, state.protocol];
  nodes.forEach((node, index) => {
    node.setAttribute("aria-pressed", index === step);
    node.querySelector("small").textContent = summary[index];
  });
  panel.innerHTML = [localSettings, rulesSettings, outboundSettings, gatewaySettings][step]();
}

flow.addEventListener("click", (event) => {
  const button = event.target.closest("button");
  if (!button) return;
  const key = button.dataset.key;
  if (key) {
    state[key] = button.textContent;
    showStep();
    panel.querySelector(`[data-key="${key}"][aria-pressed="true"]`).focus({ preventScroll: true });
  } else {
    step = Array.from(nodes).indexOf(button);
    showStep();
  }
});
showStep();
