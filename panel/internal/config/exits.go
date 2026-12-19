package config

import (
	"fmt"
	"net"
	"strings"
)

type ExitProxy struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

func (c ProtocolConfig) ExitFor(inbound string) *ExitProxy {
	id := c.ExitRoutes[inbound]
	if id == "" {
		return nil
	}
	for i := range c.ExitProxies {
		if c.ExitProxies[i].ID == id {
			return &c.ExitProxies[i]
		}
	}
	return nil
}

// Preserve settings omitted by older clients. An explicit empty route selects direct.
func (c *ProtocolConfig) MergeExits(old ProtocolConfig) error {
	if c.ExitProxies == nil {
		c.ExitProxies = old.ExitProxies
	}
	if c.ExitRoutes == nil {
		c.ExitRoutes = old.ExitRoutes
	} else {
		for tag, id := range old.ExitRoutes {
			if _, ok := c.ExitRoutes[tag]; !ok {
				c.ExitRoutes[tag] = id
			}
		}
	}
	passwords := make(map[string]string)
	for _, p := range old.ExitProxies {
		passwords[p.ID] = p.Password
	}
	for i := range c.ExitProxies {
		p := &c.ExitProxies[i]
		p.Name = strings.TrimSpace(p.Name)
		p.Host = strings.TrimSpace(p.Host)
		if strings.HasPrefix(p.Host, "[") && strings.HasSuffix(p.Host, "]") {
			p.Host = p.Host[1 : len(p.Host)-1]
		}
		if p.Username != "" && p.Password == "" {
			p.Password = passwords[p.ID]
		}
	}
	return c.ValidateExits()
}

func (c ProtocolConfig) ValidateExits() error {
	ids, names := map[string]bool{}, map[string]bool{}
	for _, p := range c.ExitProxies {
		if strings.TrimSpace(p.ID) == "" || p.Name == "" || ids[p.ID] || names[p.Name] {
			return fmt.Errorf("出口代理的名称和 ID 不能为空或重复")
		}
		ids[p.ID], names[p.Name] = true, true
		if p.Type != "http" && p.Type != "socks5" {
			return fmt.Errorf("代理「%s」仅支持 SOCKS5 或 HTTP", p.Name)
		}
		if net.ParseIP(p.Host) == nil && (len(p.Host) > 253 || (p.Host != "localhost" && !domainOnlyRe.MatchString(p.Host))) {
			return fmt.Errorf("代理「%s」请填写 IP 或域名，不含协议和端口", p.Name)
		}
		if p.Port < 1 || p.Port > 65535 {
			return fmt.Errorf("代理「%s」的端口应为 1–65535", p.Name)
		}
		if (p.Username == "") != (p.Password == "") {
			return fmt.Errorf("代理「%s」的用户名和密码需同时填写或同时留空", p.Name)
		}
	}
	for tag, id := range c.ExitRoutes {
		switch tag {
		case "vless-in", "trojan-in", "vless-reality-in", "ss-ipv6":
		default:
			return fmt.Errorf("未知的出口绑定协议 %s", tag)
		}
		if id != "" && !ids[id] {
			return fmt.Errorf("%s 绑定的出口代理不存在，请先切换出口再删除", tag)
		}
	}
	return nil
}
