package provider

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestApplianceReads(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pat_test" || r.Method != "GET" {
			t.Errorf("missing bearer or unexpected method")
		}
		switch r.URL.Path {
		case "/api/firewall/rules/17":
			fmt.Fprint(w, `{"id":17,"name":"filter","action":"Drop","direction":"in","port":"8080","enabled":true}`)
		case "/api/firewall/nat/18":
			fmt.Fprint(w, `{"id":18,"name":"out","rule_type":"MASQUERADE","interface_raw":"@wan","target":"masquerade"}`)
		case "/api/interfaces":
			fmt.Fprint(w, `{"devices":[],"vlans":[{"name":"test","parent":"lab0","vlan_id":101}]}`)
		case "/api/routing":
			fmt.Fprint(w, `{"groups":[{"name":"pair","members":[{"gateway":"labgw","tier":1,"weight":1,"usable":false}]}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	for _, tc := range []struct {
		r        *managed
		id, name string
	}{
		{NewFirewallRuleResource().(*managed), "17", "filter"},
		{NewNatRuleResource().(*managed), "18", "out"},
		{NewInterfaceResource().(*managed), "test", "test"},
		{NewGatewayGroupResource().(*managed), "pair", "pair"},
	} {
		tc.r.client = &Client{server.URL, "pat_test"}
		row, err := tc.r.read(context.Background(), tc.id)
		if err != nil || row["name"] != tc.name {
			t.Errorf("%s: %v %v", tc.r.kind, row, err)
		}
		if _, err = tc.r.read(context.Background(), "999"); !errors.Is(err, missing) {
			t.Errorf("%s: expected missing, got %v", tc.r.kind, err)
		}
	}
}
