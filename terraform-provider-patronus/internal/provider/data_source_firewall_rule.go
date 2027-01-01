package provider

import (
	"context"
	"fmt"
	"strings"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/datasource/schema"
	"github.com/hashicorp/terraform-plugin-framework/types"
)

func NewFirewallRuleDataSource() datasource.DataSource {
	return &firewallRuleDataSource{}
}

type firewallRuleDataSource struct {
	client *Client
}

type firewallRuleDataSourceModel struct {
	Name        types.String `tfsdk:"name"`
	Description types.String `tfsdk:"description"`
	Action      types.String `tfsdk:"action"`
	Interface   types.String `tfsdk:"interface"`
}

func (d *firewallRuleDataSource) Metadata(_ context.Context, req datasource.MetadataRequest, resp *datasource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_firewall_rule"
}

func (d *firewallRuleDataSource) Schema(_ context.Context, _ datasource.SchemaRequest, resp *datasource.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Fetches a Patronus firewall rule.",
		Attributes: map[string]schema.Attribute{
			"name": schema.StringAttribute{
				Description: "Name of the firewall rule.",
				Required:    true,
			},
			"description": schema.StringAttribute{
				Description: "Description of the firewall rule.",
				Computed:    true,
			},
			"action": schema.StringAttribute{
				Description: "Action (allow, deny, reject).",
				Computed:    true,
			},
			"interface": schema.StringAttribute{
				Description: "Interface name.",
				Computed:    true,
			},
		},
	}
}

func (d *firewallRuleDataSource) Configure(_ context.Context, req datasource.ConfigureRequest, resp *datasource.ConfigureResponse) {
	if req.ProviderData != nil {
		d.client = req.ProviderData.(*Client)
	}
}

func (d *firewallRuleDataSource) Read(ctx context.Context, req datasource.ReadRequest, resp *datasource.ReadResponse) {
	var data firewallRuleDataSourceModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &data)...)
	if resp.Diagnostics.HasError() {
		return
	}
	var rows []struct{ Name, Description, Action, Interface string }
	if err := d.client.request(ctx, "GET", "firewall/rules", nil, &rows); err != nil {
		resp.Diagnostics.AddError("Cannot list firewall rules", err.Error())
		return
	}
	count := 0
	for _, row := range rows {
		if row.Name == data.Name.ValueString() {
			count++
			data.Description = types.StringValue(row.Description)
			data.Action = types.StringValue(action(strings.ToLower(row.Action)))
			data.Interface = types.StringValue(row.Interface)
		}
	}
	if count != 1 {
		resp.Diagnostics.AddError("Expected one firewall rule", fmt.Sprintf("Found %d rules named %q", count, data.Name.ValueString()))
		return
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, &data)...)
}
