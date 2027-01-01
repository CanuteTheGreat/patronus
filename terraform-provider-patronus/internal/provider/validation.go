package provider

import (
	"context"
	"regexp"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

var memberSpec = regexp.MustCompile(`^[^, :]+:[1-9][0-9]*:[1-9][0-9]*(,[^, :]+:[1-9][0-9]*:[1-9][0-9]*)*$`)

func (r *managed) ValidateConfig(ctx context.Context, q resource.ValidateConfigRequest, s *resource.ValidateConfigResponse) {
	get := func(k string) string {
		var v types.String
		s.Diagnostics.Append(q.Config.GetAttribute(ctx, path.Root(k), &v)...)
		if v.IsNull() || v.IsUnknown() {
			return ""
		}
		value := v.ValueString()
		if strings.TrimSpace(value) != value || value == "" {
			s.Diagnostics.AddAttributeError(path.Root(k), "Invalid "+k, "Use a nonempty value without surrounding whitespace.")
		}
		return value
	}
	oneOf := func(k, options string) {
		v := get(k)
		if v == "" {
			return
		}
		for _, option := range strings.Fields(options) {
			if option == v {
				return
			}
		}
		s.Diagnostics.AddAttributeError(path.Root(k), "Unsupported "+k, "Choose one of "+options+".")
	}
	get("name")
	if r.overview == "" {
		get("interface")
		oneOf("protocol", "any tcp udp icmp")
	}
	switch r.kind {
	case "firewall_rule":
		oneOf("action", "allow deny reject")
		oneOf("direction", "inbound outbound any")
		oneOf("chain", "input output forward")
		chain, dir := get("chain"), get("direction")
		if chain == "" {
			chain = "input"
		}
		if dir == "" {
			dir = "inbound"
		}
		if chain == "input" && dir != "inbound" || chain == "output" && dir != "outbound" {
			s.Diagnostics.AddAttributeError(path.Root("direction"), "Unsupported direction", "Use inbound for input, outbound for output, or forward for either direction.")
		}
	case "nat_rule":
		oneOf("nat_type", "masquerade snat dnat")
		target := get("translation_address")
		kind := get("nat_type")
		if kind != "" && target != "" && (kind == "masquerade") != (target == "masquerade") {
			s.Diagnostics.AddAttributeError(path.Root("translation_address"), "Invalid translation target", "Use masquerade only with nat_type masquerade, or supply an address for snat or dnat.")
		}
	case "gateway_group":
		oneOf("trigger", "down loss latency loss_latency")
		v := get("members")
		if v == "" {
			return
		}
		if !memberSpec.MatchString(v) {
			s.Diagnostics.AddAttributeError(path.Root("members"), "Invalid gateway list", "Use gateway:tier:weight entries separated by commas, for example wan:1:1,backup:2:1.")
			return
		}
		seen := map[string]bool{}
		lastTier, lastGateway := 0, ""
		for _, entry := range strings.Split(v, ",") {
			fields := strings.Split(entry, ":")
			tier, _ := strconv.Atoi(fields[1])
			weight, _ := strconv.Atoi(fields[2])
			if tier > 5 || weight > 100 || seen[fields[0]] || tier < lastTier || tier == lastTier && fields[0] < lastGateway {
				s.Diagnostics.AddAttributeError(path.Root("members"), "Invalid gateway list", "List each gateway once, ordered by tier (1–5) then gateway name, with weights from 1 to 100.")
				return
			}
			seen[fields[0]] = true
			lastTier, lastGateway = tier, fields[0]
		}
	case "interface":
		get("parent")
		oneOf("protocol", "802.1q 802.1ad")
		var tag types.Int64
		s.Diagnostics.Append(q.Config.GetAttribute(ctx, path.Root("vlan_id"), &tag)...)
		if !tag.IsNull() && !tag.IsUnknown() && (tag.ValueInt64() < 1 || tag.ValueInt64() > 4094) {
			s.Diagnostics.AddAttributeError(path.Root("vlan_id"), "Invalid VLAN ID", "Use a tag from 1 through 4094.")
		}
	}
}
