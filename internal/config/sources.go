package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// A RuleChannel is an address where somebody publishes signed rules.
type RuleChannel struct {
	URL string `json:"url"`
	Key string `json:"key"` // public key of whoever signs them
}

// CrowdSec is the local API of a CrowdSec installation. It knows what that found
// in the logs, and the addresses that its community reports.
type CrowdSec struct {
	URL string `json:"url"` // http://127.0.0.1:8080
	Key string `json:"-"`   // TAMENG_CROWDSEC_BOUNCER_KEY
}

// A Connector hands the blocked addresses to a service in front of Tameng.
type Connector struct {
	Type    string `json:"type"`              // cloudflare | aws-waf
	Account string `json:"account,omitempty"` // cloudflare: the number of the account...
	List    string `json:"list,omitempty"`    // ...and of the list
	Region  string `json:"region,omitempty"`  // aws-waf: us-east-1 for CloudFront
	Scope   string `json:"scope,omitempty"`   // aws-waf: REGIONAL | CLOUDFRONT
	IPv4    IPSet  `json:"ipv4,omitzero"`
	IPv6    IPSet  `json:"ipv6,omitzero"`
	URL     string `json:"url,omitempty"` // instead of the usual address of the service
}

// IPSet names a set of addresses of AWS WAF.
type IPSet struct {
	Name string `json:"name"`
	ID   string `json:"id"`
}

var (
	reHexID  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reRegion = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-\d$`)
	reSet    = regexp.MustCompile(`^[\w-]{1,128}$`)
)

// Remote reports whether an entry of suspect_lists is an address on the network.
func Remote(entry string) bool {
	return strings.HasPrefix(entry, "https://") || strings.HasPrefix(entry, "http://")
}

// checkSource accepts https anywhere, and http only where nobody can listen in.
func checkSource(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
		return fmt.Errorf("%q is not a complete address", raw)
	}
	if u.Scheme == "https" {
		return nil
	}
	host := u.Hostname()
	if a, err := netip.ParseAddr(host); host == "localhost" || err == nil && (a.IsLoopback() || a.IsPrivate()) || err != nil && net.ParseIP(host) == nil && !strings.Contains(host, ".") {
		return nil // this machine, the own network, or the name of a container
	}
	return fmt.Errorf("%s must be reached over https", u.Host)
}

func (c *Config) checkSources(bad func(string, ...any)) {
	for _, l := range c.SuspectLists {
		if Remote(l) {
			if err := checkSource(l); err != nil {
				bad("suspect_lists: %v", err)
			}
		}
	}
	for _, x := range c.RuleChannels {
		if err := checkSource(x.URL); err != nil {
			bad("rule_channels: %v", err)
		}
		if b, err := base64.StdEncoding.DecodeString(x.Key); err != nil || len(b) != 32 {
			bad("rule_channels %s: key must be the public key of whoever signs the rules, as tameng channel-key prints it", x.URL)
		}
	}
	if c.CrowdSec.URL != "" {
		if err := checkSource(c.CrowdSec.URL); err != nil {
			bad("crowdsec: %v", err)
		}
		if c.CrowdSec.Key == "" {
			bad("crowdsec needs the key of a bouncer in TAMENG_CROWDSEC_BOUNCER_KEY, made with: cscli bouncers add tameng")
		}
	}
	for i, x := range c.Connectors {
		if x.URL != "" {
			if err := checkSource(x.URL); err != nil {
				bad("connectors: %v", err)
			}
		}
		switch x.Type {
		case "cloudflare":
			if !reHexID.MatchString(x.Account) || !reHexID.MatchString(x.List) {
				bad("connectors %d: cloudflare needs account and list, each with 32 hexadecimal digits", i+1)
			}
			if os.Getenv("TAMENG_CLOUDFLARE_TOKEN") == "" {
				bad("connectors %d: cloudflare needs a token that may edit account filter lists, in TAMENG_CLOUDFLARE_TOKEN", i+1)
			}
		case "aws-waf":
			if !reRegion.MatchString(x.Region) || x.Scope != "REGIONAL" && x.Scope != "CLOUDFRONT" || x.Scope == "CLOUDFRONT" && x.Region != "us-east-1" {
				bad("connectors %d: aws-waf needs a region and the scope REGIONAL, or us-east-1 and CLOUDFRONT", i+1)
			}
			named := 0
			for _, s := range []IPSet{x.IPv4, x.IPv6} {
				if s.Name == "" && s.ID == "" {
					continue
				}
				if named++; !reSet.MatchString(s.Name) || !reSet.MatchString(s.ID) {
					bad("connectors %d: ipv4 and ipv6 need the name and the id of an IP set", i+1)
				}
			}
			if named == 0 {
				bad("connectors %d: aws-waf needs the IP set to write to, in ipv4 or ipv6", i+1)
			}
			if os.Getenv("AWS_ACCESS_KEY_ID") == "" || os.Getenv("AWS_SECRET_ACCESS_KEY") == "" {
				bad("connectors %d: aws-waf needs AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY of an account that may only read and update these sets", i+1)
			}
		default:
			bad("connectors %d: type must be cloudflare or aws-waf, not %q", i+1, x.Type)
		}
	}
}
