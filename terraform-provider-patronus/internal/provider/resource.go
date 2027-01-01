package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringdefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

type object map[string]any
type managed struct {
	kind, route, overview, collection string
	client                            *Client
}

func NewFirewallRuleResource() resource.Resource {
	return &managed{kind: "firewall_rule", route: "firewall/rules"}
}
func NewNatRuleResource() resource.Resource { return &managed{kind: "nat_rule", route: "firewall/nat"} }
func NewInterfaceResource() resource.Resource {
	return &managed{kind: "interface", route: "interfaces/vlans", overview: "interfaces", collection: "vlans"}
}
func NewGatewayGroupResource() resource.Resource {
	return &managed{kind: "gateway_group", route: "routing/groups", overview: "routing", collection: "groups"}
}
func (r *managed) Metadata(_ context.Context, q resource.MetadataRequest, s *resource.MetadataResponse) {
	s.TypeName = q.ProviderTypeName + "_" + r.kind
}
func (r *managed) Configure(_ context.Context, q resource.ConfigureRequest, s *resource.ConfigureResponse) {
	if q.ProviderData != nil {
		r.client = q.ProviderData.(*Client)
	}
}

func str(v string) schema.StringAttribute {
	return schema.StringAttribute{Optional: true, Computed: true, Default: stringdefault.StaticString(v)}
}
func boolean(v bool) schema.BoolAttribute {
	return schema.BoolAttribute{Optional: true, Computed: true, Default: booldefault.StaticBool(v)}
}
func (r *managed) attributes() map[string]schema.Attribute {
	required := schema.StringAttribute{Required: true}
	name := required
	if r.overview != "" {
		name.PlanModifiers = []planmodifier.String{stringplanmodifier.RequiresReplace()}
	}
	a := map[string]schema.Attribute{
		"id":   schema.StringAttribute{Computed: true, PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()}},
		"name": name, "description": str(""),
	}
	if r.kind != "gateway_group" {
		a["enabled"] = boolean(true)
	}
	switch r.kind {
	case "interface":
		a["parent"] = required
		a["vlan_id"] = schema.Int64Attribute{Required: true}
		a["protocol"] = str("802.1q")
	case "gateway_group":
		a["members"] = required
		a["trigger"] = str("down")
	default:
		a["interface"] = required
		for _, k := range []string{"source_address", "dest_address", "protocol", "dest_port"} {
			a[k] = str("any")
		}
		if r.kind == "firewall_rule" {
			a["action"] = required
			a["log"] = boolean(false)
			a["chain"] = str("input")
			a["direction"] = str("inbound")
		} else {
			a["nat_type"] = required
			a["description"] = schema.StringAttribute{Optional: true, Computed: true}
			a["translation_address"] = required
		}
	}
	return a
}
func (r *managed) Schema(_ context.Context, _ resource.SchemaRequest, s *resource.SchemaResponse) {
	s.Schema = schema.Schema{Attributes: r.attributes()}
}
func (r *managed) ImportState(ctx context.Context, q resource.ImportStateRequest, s *resource.ImportStateResponse) {
	resource.ImportStatePassthroughID(ctx, path.Root("id"), q, s)
}

func (r *managed) wire(k string) string {
	switch k {
	case "source_address":
		return "source"
	case "dest_address":
		return "destination"
	case "dest_port":
		if r.kind == "nat_rule" {
			return "external_port"
		}
		return "port"
	case "nat_type":
		return "rule_type"
	case "translation_address":
		return "target"
	}
	return k
}
func action(v string) string {
	switch v {
	case "accept":
		return "allow"
	case "drop":
		return "deny"
	}
	return v
}
func (r *managed) read(ctx context.Context, id string) (object, error) {
	if r.overview == "" {
		if _, err := strconv.ParseUint(id, 10, 32); err != nil {
			return nil, fmt.Errorf("expected a numeric rule id: %w", err)
		}
		var row object
		err := r.client.request(ctx, "GET", r.route+"/"+id, nil, &row)
		return row, err
	}
	var overview map[string]json.RawMessage
	if err := r.client.request(ctx, "GET", r.overview, nil, &overview); err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", r.overview, err)
	}
	var rows []object
	if err := json.Unmarshal(overview[r.collection], &rows); err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row["name"] == id {
			return row, nil
		}
	}
	return nil, missing
}

func (r *managed) refresh(ctx context.Context, id string, state *tfsdk.State, d *diag.Diagnostics, afterWrite bool) {
	row, err := r.read(ctx, id)
	if errors.Is(err, missing) && !afterWrite {
		state.RemoveResource(ctx)
		return
	}
	if err != nil {
		d.AddError("Cannot read "+r.kind, err.Error())
		return
	}
	if row == nil {
		d.AddError("Empty appliance response", "Expected an object for "+r.kind)
		return
	}
	row["id"] = id
	if row["description"] == nil {
		row["description"] = ""
	}
	switch r.kind {
	case "firewall_rule":
		row["action"] = action(strings.ToLower(fmt.Sprint(row["action"])))
		if row["direction"] == "in" {
			row["direction"] = "inbound"
		} else if row["direction"] == "out" {
			row["direction"] = "outbound"
		}
	case "nat_rule":
		row["interface"] = row["interface_raw"]
		row["rule_type"] = strings.ToLower(fmt.Sprint(row["rule_type"]))
	case "gateway_group":
		var members []string
		list, ok := row["members"].([]any)
		if !ok {
			d.AddError("Invalid gateway group", "Expected a members array")
			return
		}
		for _, item := range list {
			m, ok := item.(map[string]any)
			if !ok {
				d.AddError("Invalid gateway member", "Expected a gateway object")
				return
			}
			members = append(members, fmt.Sprintf("%s:%v:%v", m["gateway"], m["tier"], m["weight"]))
		}
		row["members"] = strings.Join(members, ",")
	}
	for k := range r.attributes() {
		v, ok := row[r.wire(k)]
		if !ok {
			d.AddError("Incomplete "+r.kind+" response", "Missing "+r.wire(k))
			return
		}
		if n, ok := v.(float64); ok {
			v = int64(n)
		}
		d.Append(state.SetAttribute(ctx, path.Root(k), v)...)
	}
}
func (r *managed) Read(ctx context.Context, q resource.ReadRequest, s *resource.ReadResponse) {
	var id string
	s.Diagnostics.Append(q.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if !s.Diagnostics.HasError() {
		r.refresh(ctx, id, &s.State, &s.Diagnostics, false)
	}
}
func (r *managed) write(ctx context.Context, p tfsdk.Plan, state *tfsdk.State, d *diag.Diagnostics, create bool) {
	body := object{}
	var id string
	for k, a := range r.attributes() {
		key := r.wire(k)
		switch a.(type) {
		case schema.BoolAttribute:
			var v bool
			d.Append(p.GetAttribute(ctx, path.Root(k), &v)...)
			body[key] = v
		case schema.Int64Attribute:
			var v int64
			d.Append(p.GetAttribute(ctx, path.Root(k), &v)...)
			body[key] = v
		default:
			if k == "id" {
				if !create {
					d.Append(p.GetAttribute(ctx, path.Root(k), &id)...)
				}
				continue
			}
			var v string
			if k == "description" && r.kind == "nat_rule" {
				var desc types.String
				d.Append(p.GetAttribute(ctx, path.Root(k), &desc)...)
				body[key] = desc.ValueString()
				continue
			}
			d.Append(p.GetAttribute(ctx, path.Root(k), &v)...)
			body[key] = v
		}
	}
	if d.HasError() {
		return
	}
	// PUT replaces the whole rule. Preserve match criteria outside this schema.
	if !create && r.overview == "" {
		current, err := r.read(ctx, id)
		if err != nil {
			d.AddError("Cannot read rule before update", err.Error())
			return
		}
		keys := []string{"interface_out", "schedule", "ip_version", "icmp_type", "gateway"}
		if r.kind == "nat_rule" {
			keys = []string{"reflection", "external_address"}
		}
		for _, k := range keys {
			if v, ok := current[k]; ok && v != "" && v != "any" {
				body[k] = v
			}
		}
	}
	method, route := "POST", r.route
	if !create && r.kind != "interface" {
		method = "PUT"
		route += "/" + url.PathEscape(id)
	}
	if r.overview != "" {
		id = body["name"].(string)
	}
	if create && r.kind == "interface" {
		_, err := r.read(ctx, id)
		if !errors.Is(err, missing) {
			if err == nil {
				err = errors.New("VLAN already exists, import it first")
			}
			d.AddError("Cannot create VLAN", err.Error())
			return
		}
	}
	// Rule creation returns a numeric ID. Other writes return status objects.
	var result struct{ ID *uint32 }
	if err := r.client.request(ctx, method, route, body, &result); err != nil {
		d.AddError("Cannot write "+r.kind, err.Error())
		return
	}
	if create && r.overview == "" {
		if result.ID == nil {
			d.AddError("Missing rule ID", "The appliance did not return an ID after creation.")
			return
		}
		id = strconv.FormatUint(uint64(*result.ID), 10)
	}
	*state = tfsdk.State{Raw: p.Raw, Schema: p.Schema}
	d.Append(state.SetAttribute(ctx, path.Root("id"), id)...)
	r.refresh(ctx, id, state, d, true)
}
func (r *managed) Create(ctx context.Context, q resource.CreateRequest, s *resource.CreateResponse) {
	r.write(ctx, q.Plan, &s.State, &s.Diagnostics, true)
}
func (r *managed) Update(ctx context.Context, q resource.UpdateRequest, s *resource.UpdateResponse) {
	r.write(ctx, q.Plan, &s.State, &s.Diagnostics, false)
}
func (r *managed) Delete(ctx context.Context, q resource.DeleteRequest, s *resource.DeleteResponse) {
	var id types.String
	s.Diagnostics.Append(q.State.GetAttribute(ctx, path.Root("id"), &id)...)
	if s.Diagnostics.HasError() {
		return
	}
	if err := r.client.request(ctx, "DELETE", r.route+"/"+url.PathEscape(id.ValueString()), nil, nil); err != nil && !errors.Is(err, missing) {
		s.Diagnostics.AddError("Cannot delete "+r.kind, err.Error())
	}
}
