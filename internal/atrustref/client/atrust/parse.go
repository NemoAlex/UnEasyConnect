package atrust

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"inet.af/netaddr"
	"uneasyconnect/internal/atrustref/client"
	"uneasyconnect/internal/atrustref/client/atrust/auth"
	"uneasyconnect/internal/atrustref/internal/ipresource"
	"uneasyconnect/internal/atrustref/log"
)

type ClientResource struct {
	Data struct {
		AppList struct {
			Data struct {
				AppInfo []struct {
					Apps []resourceApp
				}

				Config struct {
					NodeGroupConf struct {
						MajorNodeGroup struct {
							ID string
						}
						NodeGroupList []resourceNodeGroup
					}
				}
			}
		}

		SDPPolicy struct {
			Data struct {
				ClientOption struct {
					Tun0RTT struct {
						MaxIdleConnNum    int64 `json:"maxIdleConnNum"`
						MaxIdleLingerTime int64 `json:"maxIdleLingerTime"`
						MinIdleConnNum    int64 `json:"minIdleConnNum"`
						Enable            bool  `json:"enable"`
						PreConnNum        int64 `json:"preConnNum"`
					} `json:"tun0rtt"`

					DNSOption struct {
						FirstDNS  string
						SecondDNS string
					}

					DNSOptionV2 struct {
						FirstDNS  string
						SecondDNS string
					}
				}
			}
		}
	}
}

type resourceNodeGroup struct {
	ID            string
	RouteStrategy RouteStrategy
	AddressInfo   []struct {
		Address string
		Type    string
	}
}

func (g resourceNodeGroup) lines(server string, routes *netaddr.IPSetBuilder) (NodeGroup, error) {
	out := NodeGroup{RouteStrategy: g.RouteStrategy.defaults()}
	var malformed error
	for _, info := range g.AddressInfo {
		address := nodeAddress(info.Address, server)
		// Initial setup has always excluded every advertised IPv4 endpoint
		// from VPN routes, including line types this client cannot dial.
		if routes != nil && address != "" {
			host, _, _ := net.SplitHostPort(address)
			if ip := net.ParseIP(host); ip.To4() != nil {
				routes.Remove(netaddr.MustParseIP(ip.String()))
			}
		}
		var lines *[]string
		switch strings.ToLower(info.Type) {
		case "wan":
			lines = &out.WAN
		case "lan":
			lines = &out.LAN
		case "":
			malformed = errors.New("aTrust 缺少隧道节点类型")
			continue
		default:
			continue
		}
		if address == "" {
			malformed = errors.New("aTrust 隧道节点地址无效")
			continue
		}
		*lines = append(*lines, address)
	}
	return out, malformed
}

// The legacy tunnel parser ignores status fields, including non-numeric
// values. Only validate them when accepting a new set of SPA destinations.
func checkSPAStatus(resource []byte) error {
	var r struct {
		Code *int
		Data struct {
			AppList struct{ Code *int }
		}
	}
	if json.Unmarshal(resource, &r) != nil {
		return errors.New("aTrust SPA 资源响应状态无效")
	}
	// Some controllers omit the nested appList status on success.
	for _, code := range []*int{r.Code, r.Data.AppList.Code} {
		if code == nil || *code == 0 {
			continue
		}
		if *code == 10000004 || *code == 75500002 {
			return auth.ErrSessionInvalid
		}
		return errors.New("aTrust 未返回成功的 SPA 隧道节点配置")
	}
	if r.Code == nil {
		return errors.New("aTrust 缺少 SPA 资源响应状态")
	}
	return nil
}

// SPANodeGroups reads a complete replacement snapshot without mutating live
// routes, application grants or DNS. Only an explicit [] clears all targets.
func SPANodeGroups(resource []byte, server string) (map[string]NodeGroup, error) {
	if err := checkSPAStatus(resource); err != nil {
		return nil, err
	}
	var r ClientResource
	if err := json.Unmarshal(resource, &r); err != nil {
		return nil, errors.New("aTrust 节点列表响应无效")
	}
	list := r.Data.AppList.Data.Config.NodeGroupConf.NodeGroupList
	if list == nil {
		return nil, errors.New("aTrust 缺少节点列表")
	}
	groups := make(map[string]NodeGroup, len(list))
	for _, group := range list {
		if _, duplicate := groups[group.ID]; duplicate || group.ID == "" || group.AddressInfo == nil {
			return nil, errors.New("aTrust 节点组无效")
		}
		lines, err := group.lines(server, nil)
		if err != nil {
			return nil, err
		}
		// An explicit empty list can revoke lines. Unknown line types alone
		// cannot express that intent, so keep the entire previous snapshot.
		if len(group.AddressInfo) != 0 && len(lines.WAN)+len(lines.LAN) == 0 {
			return nil, errors.New("aTrust SPA 节点组没有可识别的线路类型")
		}
		groups[group.ID] = lines
	}
	return groups, nil
}

type resourceApp struct {
	ID                 string
	NodeGroupID        string
	AccessModel        string
	EnableTCPPrefL3    bool
	AddrPretend        any `json:"addrPretend"`
	AddressList        []resourceAddress
	ExcludeAddressList []resourceAddress
}

type resourceAddress struct {
	Protocol string
	Port     string
	Host     string
	IP       []string
}

func resourceAddrPretend(value any) bool {
	if value, ok := value.(bool); ok {
		return value
	}
	return true
}

func (c *Client) parseResource(resource []byte) error {
	log.Println("Parsing resource...")

	d, ok := c.underlayDialer.(interface {
		SPAEnabled() bool
		ConfigureSPANodes(map[string]NodeGroup) error
	})
	spa := ok && d.SPAEnabled()
	if spa {
		if err := checkSPAStatus(resource); err != nil {
			return err
		}
	}

	var clientResource ClientResource
	err := json.Unmarshal(resource, &clientResource)
	if err != nil {
		return err
	}

	ipSetBuilder := netaddr.IPSetBuilder{}
	c.ipResources = make([]client.IPResource, 0)
	c.domainResources = make(client.DomainResources)
	c.exclusions = make(map[string][]resourceAddress)
	c.dnsResource = make(map[string][]net.IP)

	for _, app := range clientResource.Data.AppList.Data.AppInfo {
		for _, appItem := range app.Apps {
			if appItem.AccessModel != "L3VPN" {
				log.DebugPrintf("Ignore unsupported aTrust access model %q for app %s", appItem.AccessModel, appItem.ID)
				continue
			}
			if len(appItem.ExcludeAddressList) > 0 {
				c.exclusions[appItem.ID] = append(c.exclusions[appItem.ID], appItem.ExcludeAddressList...)
			}
			for _, address := range appItem.AddressList {
				if address.Protocol == "icmp" {
					// ICMP has no transport port. Keep the protocol restriction.
					address.Port = "0"
				}
				if address.Protocol == "tcp" || address.Protocol == "udp" || address.Protocol == "all" || address.Protocol == "icmp" {
					// Handle port
					portStr := address.Port
					var portMin, portMax int
					if strings.Contains(portStr, "-") {
						// Handle port range
						ports := strings.Split(portStr, "-")
						if len(ports) != 2 {
							log.DebugPrintf("invalid port range: %s", portStr)
							continue
						}
						portMin, err = strconv.Atoi(ports[0])
						if err != nil {
							log.DebugPrintf("invalid port range: %s", portStr)
							continue
						}
						portMax, err = strconv.Atoi(ports[1])
						if err != nil {
							log.DebugPrintf("invalid port range: %s", portStr)
							continue
						}
					} else {
						// Handle single port
						portMin, err = strconv.Atoi(portStr)
						if err != nil {
							log.DebugPrintf("invalid port: %s", portStr)
							continue
						}
						portMax = portMin // Single port means min and max are the same
					}

					// Handle host
					hostStr := address.Host
					isDomain := false
					// First, try to parse the host as an IP address
					ip := net.ParseIP(hostStr)
					if ip == nil {
						// Try to parse as CIDR notation (e.g. 10.13.0.0/16)
						if _, ipNet, cidrErr := net.ParseCIDR(hostStr); cidrErr == nil {
							ip4 := ipNet.IP.To4()
							if ip4 != nil {
								ipMax4 := make(net.IP, len(ip4))
								for i := range ip4 {
									ipMax4[i] = ip4[i] | ^ipNet.Mask[i]
								}
								ipSetBuilder.AddPrefix(netaddr.MustParseIPPrefix(hostStr))

								c.ipResources = append(c.ipResources, client.IPResource{
									IPMin:           ip4.To16(),
									IPMax:           ipMax4.To16(),
									PortMin:         portMin,
									PortMax:         portMax,
									Protocol:        address.Protocol,
									AppID:           appItem.ID,
									NodeGroupID:     appItem.NodeGroupID,
									EnableTCPPrefL3: appItem.EnableTCPPrefL3,
								})

								log.DebugPrintf("Add CIDR: %s (%s ~ %s), Port range: %d ~ %d, [%s]", hostStr, ip4, ipMax4, portMin, portMax, address.Protocol)
							} else {
								log.DebugPrintf("IPv6 CIDR found: %s, skipping", hostStr)
							}
						} else if ipParts := strings.Split(hostStr, "-"); len(ipParts) == 2 {
							ipMin := net.ParseIP(ipParts[0])
							ipMax := net.ParseIP(ipParts[1])
							if ipMin != nil && ipMax != nil {
								// It's a range of IP addresses
								if ipMin.To4() != nil {
									ipSetBuilder.AddRange(netaddr.IPRangeFrom(netaddr.MustParseIP(ipMin.String()), netaddr.MustParseIP(ipMax.String())))

									c.ipResources = append(c.ipResources, client.IPResource{
										IPMin:           ipMin,
										IPMax:           ipMax,
										PortMin:         portMin,
										PortMax:         portMax,
										Protocol:        address.Protocol,
										AppID:           appItem.ID,
										NodeGroupID:     appItem.NodeGroupID,
										EnableTCPPrefL3: appItem.EnableTCPPrefL3,
									})

									log.DebugPrintf("Add IP range: %s ~ %s, Port range: %d ~ %d, [%s]", ipMin, ipMax, portMin, portMax, address.Protocol)
								} else {
									log.DebugPrintf("IPv6 address range found: %s ~ %s, skipping", ipMin, ipMax)
								}
							} else {
								isDomain = true
							}
						} else {
							isDomain = true
						}
					} else {
						// It's an IP address
						if ip.To4() != nil {
							ipSetBuilder.Add(netaddr.MustParseIP(ip.String()))

							c.ipResources = append(c.ipResources, client.IPResource{
								IPMin:           ip,
								IPMax:           ip,
								PortMin:         portMin,
								PortMax:         portMax,
								Protocol:        address.Protocol,
								AppID:           appItem.ID,
								NodeGroupID:     appItem.NodeGroupID,
								EnableTCPPrefL3: appItem.EnableTCPPrefL3,
							})

							log.DebugPrintf("Add IP: %s, Port range: %d ~ %d, [%s]", ip, portMin, portMax, address.Protocol)
						} else {
							log.DebugPrintf("IPv6 address found: %s, skipping", ip)
						}
					}

					if isDomain {
						domain := normalizePolicyDomain(hostStr)
						if domain == "" {
							log.DebugPrintf("Ignore unsupported domain pattern: %s", hostStr)
							continue
						}
						c.addDomainResource(domain, address, client.DomainResource{
							PortMin:         portMin,
							PortMax:         portMax,
							Protocol:        address.Protocol,
							AppID:           appItem.ID,
							NodeGroupID:     appItem.NodeGroupID,
							EnableTCPPrefL3: appItem.EnableTCPPrefL3,
							AddrPretend:     resourceAddrPretend(appItem.AddrPretend),
						}, &ipSetBuilder)
					}
				}
			}
		}
	}

	dnsOption := clientResource.Data.SDPPolicy.Data.ClientOption.DNSOption
	if dnsOption.FirstDNS == "" {
		dnsOption = clientResource.Data.SDPPolicy.Data.ClientOption.DNSOptionV2
	}
	c.dnsServers = c.dnsServers[:0]
	for _, server := range []string{dnsOption.FirstDNS, dnsOption.SecondDNS} {
		if server != "" {
			c.dnsServers = append(c.dnsServers, server)
		}
	}
	if len(c.dnsServers) > 0 {
		c.dnsServer = c.dnsServers[0]
		log.DebugPrintf("Set DNS servers: %v", c.dnsServers)
	} else {
		c.dnsServer = ""
		log.DebugPrintf("No DNS server found")
	}
	c.MajorNodeGroup = clientResource.Data.AppList.Data.Config.NodeGroupConf.MajorNodeGroup.ID
	c.NodeGroups = make(map[string]NodeGroup)
	for _, nodeGroup := range clientResource.Data.AppList.Data.Config.NodeGroupConf.NodeGroupList {
		// Initial setup can still use other valid lines in a partial group.
		addresses, _ := nodeGroup.lines(c.serverAddress, &ipSetBuilder)
		c.NodeGroups[nodeGroup.ID] = addresses
		log.DebugPrintf(
			"Node Group ID: %s, WAN Addresses: %v, LAN Addresses: %v",
			nodeGroup.ID,
			addresses.WAN,
			addresses.LAN,
		)
	}

	if spa {
		if err := d.ConfigureSPANodes(c.NodeGroups); err != nil {
			return err
		}
	}

	c.ipSet, _ = ipSetBuilder.IPSet()
	c.resourceIndex = ipresource.New(c.ipResources)

	return nil
}

// Keep the combined host list for resource reporting and IP routes, but
// never use it as a backend list across different applications or ports.
func (c *Client) addDomainResource(domain string, address resourceAddress, rule client.DomainResource, set *netaddr.IPSetBuilder) {
	// Gateways can split one service's addresses across multiple entries.
	grants := c.domainResources[domain]
	i := slices.IndexFunc(grants, func(prior client.DomainResource) bool {
		prior.Mapping = nil
		return prior == rule
	})
	if i < 0 {
		i = len(grants)
		grants = append(grants, rule)
		c.domainResources[domain] = grants
	}
	for _, raw := range address.IP {
		ip := net.ParseIP(raw)
		if ip.To4() == nil {
			continue
		}
		addr := netip.AddrFrom4([4]byte(ip.To4()))
		set.Add(netaddr.IPFrom4(addr.As4()))
		c.dnsResource[address.Host] = append(c.dnsResource[address.Host], ip)
		c.ipResources = append(c.ipResources, client.IPResource{
			IPMin: ip, IPMax: ip, PortMin: rule.PortMin, PortMax: rule.PortMax,
			Protocol: rule.Protocol, AppID: rule.AppID, NodeGroupID: rule.NodeGroupID,
			EnableTCPPrefL3: rule.EnableTCPPrefL3,
		})
		if strings.HasPrefix(domain, ".") || !addr.IsGlobalUnicast() {
			continue
		}
		if grants[i].Mapping == nil {
			grants[i].Mapping = &client.DomainMapping{}
		}
		m := grants[i].Mapping
		if !slices.Contains(m.IPs, addr) {
			m.IPs = append(m.IPs, addr)
		}
	}
}

func normalizePolicyDomain(domain string) string {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if strings.HasPrefix(domain, "*.") {
		return domain[1:]
	}
	if strings.Contains(domain, "*") {
		return ""
	}
	return domain
}

// Excluded checks only the selected application, including when a domain
// is carried over an IP tunnel. Do not retry a denied target on another path.
func (c *Client) Excluded(app, host string, ip netip.Addr, protocol string, port int) bool {
	for _, rule := range c.exclusions[app] {
		if rule.Protocol != "" && rule.Protocol != "all" && rule.Protocol != protocol {
			continue
		}
		if rule.Port != "" && rule.Port != "*" && protocol != "icmp" {
			min, max, ranged := strings.Cut(rule.Port, "-")
			if !ranged {
				max = min
			}
			lo, e1 := strconv.Atoi(min)
			hi, e2 := strconv.Atoi(max)
			if e1 == nil && e2 == nil && (port < lo || port > hi) {
				continue
			}
		}
		name := normalizePolicyDomain(rule.Host)
		if rule.Host == "*" || host != "" && (name == host || strings.HasPrefix(name, ".") && strings.HasSuffix(host, name)) {
			return true
		}
		if !ip.IsValid() {
			continue
		}
		if name == ip.String() || slices.Contains(rule.IP, ip.String()) {
			return true
		}
		if r, err := netip.ParsePrefix(name); err == nil && r.Contains(ip) {
			return true
		}
		if start, end, ok := strings.Cut(name, "-"); ok {
			a, e1 := netip.ParseAddr(start)
			b, e2 := netip.ParseAddr(end)
			if e1 == nil && e2 == nil && !ip.Less(a) && !b.Less(ip) {
				return true
			}
		}
	}
	return false
}
