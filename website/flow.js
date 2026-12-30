const flow = document.querySelector("#flow");
const nodes = flow.querySelectorAll(".steps button");
const panel = flow.querySelector(".settings");
const state = {
  local: "系统TUN",
  route: "VPN 服务器下发",
  dns: "自动",
  outbound: "直连",
  protocol: "EasyConnect",
  login: "账号密码",
  domain: "自动获取",
  category: "",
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

const loginGroups = {
  EasyConnect: { "": ["账号密码", "客户端证书"] },
  aTrust: {
    常规: ["账号密码", "手机号短信", "证书", "扫码"],
    浏览器登录: ["CAS", "OAuth2", "HTTPS OAuth2"],
    第三方登录: ["钉钉", "浙政钉", "企业微信", "飞书"],
    官方客户端: ["一键登录", "浏览器交接"],
  },
  "天融信 TopSAP": {
    账号: ["账号密码", "短信登录"],
    证书: ["文件证书", "证书加密码"],
    扫码: ["手机 TopSAP", "企业微信", "钉钉"],
    浏览器: ["单点登录"],
  },
  "SSH 隧道": { "": ["账号密码", "私钥", "SSH Agent"] },
};

function isSSH() {
  return state.protocol === "SSH 隧道";
}

function accessModes() {
  const modes = ["系统TUN"];
  if (isSSH() || (state.protocol !== "天融信 TopSAP" && state.login === "账号密码")) modes.push("SOCKS5共享端口");
  modes.push("SOCKS5独立端口");
  if (state.protocol === "aTrust") modes.push("网页应用");
  return modes;
}

function localSettings() {
  const descriptions = {
    "系统TUN": "应用无需设置代理，系统按分流规则将流量转给 VPN。需要管理员授权。",
    "SOCKS5共享端口": "多个VPN共用一个端口，根据分流规则，自动分发流量。仅支持TCP。",
    "SOCKS5独立端口": "每个VPN单独监听一个端口。支持TCP和UDP。",
    "网页应用": "仅保持 aTrust 网页应用会话，不建立隧道。浏览器可能需要单独登录。",
  };
  if (isSSH()) {
    descriptions["系统TUN"] = "按分流规则转发 TCP，需要管理员授权。";
    descriptions["SOCKS5独立端口"] = "仅支持 TCP，请启用代理端域名解析。";
  }
  let content = choices("本机接入模式", "local", accessModes()) + "<p>" + descriptions[state.local] + "</p>";
  if (state.local === "SOCKS5独立端口") content += examples([["本地监听地址", "127.0.0.1:1081"]]) + "<p>端口填 0 可自动分配。</p>";
  if (state.local === "SOCKS5共享端口") content += examples([["全局监听地址", "127.0.0.1:17890"]]) + "<p>支持 SSH 隧道、EasyConnect 和 aTrust 账号密码登录。</p>";
  return content;
}

function usesRoutes() {
  return isSSH() || state.local === "系统TUN" || state.local === "SOCKS5共享端口";
}

function rulesSettings() {
  if (isSSH()) {
    const fields = [["排除地址", "10.20.0.9"]];
    if (state.route === "自定义") fields.unshift(["包含目标", "10.20.0.0/16, *.internal.example:443"]);
    return choices("路由模式", "route", ["自定义", "全局代理"]) + examples(fields) +
      "<p>域名由 SSH 服务器解析，IP 排除规则仅适用于地址和静态映射。</p>";
  }
  if (state.local === "网页应用") return "<p>网页应用使用浏览器的网络与 DNS 设置。</p>";
  const fields = [];
  if (usesRoutes()) {
    if (state.route === "自定义") fields.push(["包含网段", "10.20.0.0/16"]);
    fields.push(["排除地址", "10.20.0.9"]);
  }
  if (state.dns === "手动") fields.push(["DNS 服务器", "10.20.0.53"]);
  if (state.local === "系统TUN" && state.dns !== "禁用") fields.push(["分域后缀", "internal.example"]);
  fields.push(["域名映射", "app.internal.example=10.20.0.8"]);
  return (
    (usesRoutes() ? choices("路由模式", "route", ["VPN 服务器下发", "全局代理", "自定义"]) : "") +
    choices("DNS 模式", "dns", ["自动", "手动", "禁用"]) +
    examples(fields)
  );
}

function outboundSettings() {
  const fields = [["连接超时", "15 秒"]];
  if (isSSH()) return examples(fields) + "<p>使用内置 SSH，可通过 SSH Config 设置多级 ProxyJump。</p>";
  if (state.outbound === "SSH 隧道") {
    fields.push(["SSH 主机", "vpn-exit"], ["SSH 配置文件", "~/.ssh/config"], ["SSH 私钥文件", "~/.ssh/id_ed25519"]);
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
  const groups = loginGroups[state.protocol];
  const controls = choices("VPN 协议", "protocol", Object.keys(loginGroups)) +
    (state.category ? choices("登录类别", "category", Object.keys(groups)) : "") +
    choices("登录方式", "login", groups[state.category]);
  if (isSSH()) {
    const fields = [["SSH 主机", "office"], ["SSH 端口", "22"], ["SSH 用户名", "deploy"]];
    if (state.login === "账号密码") fields.push(["SSH 密码", "••••••••"]);
    if (state.login === "私钥") fields.push(["SSH 私钥文件", "~/.ssh/id_ed25519"]);
    return controls + (state.login === "SSH Agent" ? "<p>使用本机 SSH Agent 中已加载的密钥登录。</p>" : "") + examples(fields);
  }

  const handoff = state.category === "官方客户端";
  const fields = [["VPN 服务器地址", "https://vpn.example.com"]];
  let hint = "";
  if (state.login === "账号密码") {
    fields.push(["用户名", "demo"], ["密码", "••••••••"], ["TOTP 动态口令", "可选"]);
  } else if (state.login === "手机号短信") {
    fields.push(["手机号", "138****5678"]);
  } else if (state.login === "短信登录") {
    fields.push(["用户名或手机号", "demo"]);
  } else if (state.login.includes("证书")) {
    fields.push(["客户端证书", "client.pem"]);
    if (state.login === "证书加密码") fields.push(["用户名", "可选"], ["密码", "••••••••"]);
  } else if (handoff) {
    hint = "通过本机官方客户端交接同一 VPN 服务器的登录状态。";
  } else if (state.category.startsWith("浏览器")) {
    hint = "连接时在浏览器中完成认证。";
  } else {
    hint = "连接时使用" + (state.login === "扫码" ? "手机" : state.login) + "扫码并确认登录。";
  }
  if (state.login !== "账号密码" && state.login !== "手机号短信") {
    hint += "此登录方式为实验性功能，需 VPN 服务器支持。";
  }
  return controls +
    (state.protocol === "aTrust" && !handoff ? choices("认证域示例", "domain", ["自动获取", "员工", "访客"]) : "") +
    (hint ? "<p>" + hint + "</p>" : "") + examples(fields);
}

function showStep() {
  const rules = usesRoutes() ? (state.route === "自定义" ? "自定义路由" : state.route) : state.local === "网页应用" ? "浏览器设置" : "DNS 与映射";
  nodes[1].querySelector("strong").textContent = usesRoutes() ? "分流规则" : "域名解析";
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
    if (state[key] === button.textContent) return;
    state[key] = button.textContent;
    if (key === "protocol") {
      state.category = Object.keys(loginGroups[state.protocol])[0];
      state.domain = "自动获取";
      if (isSSH()) {
        state.route = "自定义";
        state.outbound = "直连";
      }
    }
    if (key === "protocol" || key === "category") {
      state.login = loginGroups[state.protocol][state.category][0];
    }
    if (key === "protocol" || key === "category" || key === "login") {
      state.domain = "自动获取";
      if (!accessModes().includes(state.local)) state.local = "SOCKS5独立端口";
    }
    showStep();
    panel.querySelector(`[data-key="${key}"][aria-pressed="true"]`).focus({ preventScroll: true });
  } else {
    step = Array.from(nodes).indexOf(button);
    showStep();
  }
});
showStep();
