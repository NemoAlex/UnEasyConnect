const routing = document.querySelector("#routing");
const switches = routing.querySelectorAll("input");
const target = routing.querySelector("#target");
const preferred = routing.querySelector("#preferred");

function updateRoute() {
  const online = Array.from(switches).filter(input => input.checked).map(input => input.value);
  routing.querySelector("output").value = online.length + " / " + switches.length + " 在线";
  const routes = target.value.split(",");
  preferred.hidden = routes.length === 1;
  const rule = preferred.hidden ? "" : preferred.value;
  const matches = routes.filter(name => online.includes(name));
  const result = routing.querySelector("#result");
  if (!online.length) result.value = "所有 VPN 均已断开";
  else if (rule) result.value = online.includes(rule) ? "指定连接 → " + rule : rule + " 已断开，拒绝请求";
  else if (!matches.length) result.value = "没有匹配的在线 VPN";
  else if (matches.length > 1) result.value = "两条规则优先级相同，拒绝请求。请指定连接。";
  else result.value = "自动匹配 → " + matches[0];
}
routing.addEventListener("change", updateRoute);
updateRoute();

const directory = document.querySelector("#directory");
const vpn = directory.querySelector("select");
const search = directory.querySelector("input");
function filterResources() {
  const query = search.value.trim().toLowerCase();
  let count = 0;
  for (const item of directory.querySelectorAll("li")) {
    item.hidden = !item.querySelector("small").textContent.startsWith(vpn.value) ||
      !item.textContent.toLowerCase().includes(query);
    if (!item.hidden) count++;
  }
  directory.querySelector("output").value = count ? count + " 项资源" : "没有匹配的资源，请更换 VPN 或关键词。";
}
vpn.addEventListener("change", filterResources);
search.addEventListener("input", filterResources);
filterResources();
