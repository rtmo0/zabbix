// SPDX-License-Identifier: AGPL-3.0-only
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

type api struct {
	endpoint string
	client   *http.Client
}
type params map[string]any
type session struct {
	ID   string      `json:"sessionid"`
	User string      `json:"userid"`
	MFA  json.Number `json:"mfaid"`
}
type computer struct {
	ID      string `json:"hostid"`
	Host    string `json:"host"`
	Name    string `json:"name"`
	View    bool   `json:"view"`
	Control bool   `json:"control"`
}
type rule struct {
	Name   string
	Status json.Number
}

type identity struct {
	Policy   policy          `json:"-"`
	Pages    map[string]bool `json:"-"`
	Actions  []rule          `json:"-"`
	ID       string          `json:"userid"`
	Username string          `json:"username"`
	Role     string          `json:"roleid"`
}

var errAPI = errors.New("Zabbix API unavailable")
var errDenied = errors.New("access denied")

// Only fixed server-side methods are exposed. Never proxy arbitrary browser JSON-RPC requests.
func (a api) call(ctx context.Context, sid, method string, in any, out any) error {
	data, err := json.Marshal(params{"jsonrpc": "2.0", "id": 1, "method": method, "params": in})
	if err != nil {
		return errAPI
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.endpoint, bytes.NewReader(data))
	if err != nil {
		return errAPI
	}
	req.Header.Set("Content-Type", "application/json")
	if sid != "" {
		req.Header.Set("Authorization", "Bearer "+sid)
	}
	res, err := a.client.Do(req)
	if err != nil {
		return errAPI
	}
	defer res.Body.Close()
	var reply struct {
		Result json.RawMessage
		Error  *struct{ Code int }
	}
	if res.StatusCode != 200 || json.NewDecoder(io.LimitReader(res.Body, 16<<20)).Decode(&reply) != nil {
		return errAPI
	}
	if reply.Error != nil {
		return errDenied
	}
	if len(reply.Result) == 0 || string(reply.Result) == "null" || json.Unmarshal(reply.Result, out) != nil {
		return errAPI
	}
	return nil
}

// Fetch the current role on every request. Never accept role or user IDs from the browser.
func (a api) access(ctx context.Context, s session) (identity, error) {
	var users []identity
	var user identity
	if err := a.call(ctx, s.ID, "user.get", params{"userids": []string{s.User}, "output": []string{"userid", "roleid", "username"}}, &users); err != nil {
		return user, err
	}
	if len(users) != 1 || users[0].ID != s.User || users[0].Role == "" || users[0].Username == "" {
		return user, errDenied
	}
	user = users[0]
	var roles []struct {
		Role  string `json:"roleid"`
		Rules struct {
			policy
			Actions []rule
			UI      []rule
		}
	}
	if err := a.call(ctx, s.ID, "role.get", params{"roleids": []string{user.Role}, "output": []string{"roleid"}, "selectRules": []string{"actions", "ui", "api.access", "api.mode", "api"}}, &roles); err != nil {
		return user, err
	}
	if len(roles) != 1 || roles[0].Role != user.Role {
		return user, errDenied
	}
	user.Policy = roles[0].Rules.policy
	user.Actions = roles[0].Rules.Actions
	user.Pages = make(map[string]bool)
	for _, r := range roles[0].Rules.UI {
		switch r.Name {
		case "monitoring.hosts", "monitoring.problems", "monitoring.latest_data":
			user.Pages[r.Name] = r.Status == "1"
		}
	}
	return user, nil
}

func (p *portal) computers(ctx context.Context, s session, only string) (identity, []computer, error) {
	a := p.api
	user, err := a.access(ctx, s)
	if err != nil {
		return user, nil, err
	}
	var view, control bool
	for _, rule := range user.Actions {
		switch rule.Name {
		case "remote_desktop_view":
			view = rule.Status == "1"
		case "remote_desktop_control":
			control = rule.Status == "1"
		}
	}
	result := []computer{}
	if !view && !control {
		return user, result, nil
	}
	if p.store != nil {
		return p.store.computers(ctx, s, user, only, view, control)
	}
	query := params{"output": []string{"hostid", "host", "name"}, "selectTags": []string{"tag", "value"}, "tags": []params{{"tag": "device", "value": "computer", "operator": 1}}, "sortfield": "name"}
	if only != "" {
		query["hostids"] = []string{only}
	}
	var hosts []struct {
		computer
		Tags []struct{ Tag, Value string }
	}
	if err := a.call(ctx, s.ID, "host.get", query, &hosts); err != nil {
		return user, nil, err
	}
	writable := map[string]bool{}
	if control && len(hosts) > 0 {
		query["editable"] = true
		query["output"] = []string{"hostid"}
		delete(query, "selectTags")
		var ids []computer
		if err := a.call(ctx, s.ID, "host.get", query, &ids); err != nil {
			return user, nil, err
		}
		for _, h := range ids {
			writable[h.ID] = true
		}
	}
	for _, h := range hosts {
		if h.ID == "" || h.Host == "" || (only != "" && h.ID != only) {
			continue
		}
		for _, tag := range h.Tags {
			if tag.Tag == "device" && tag.Value == "computer" {
				h.View = view
				h.Control = control && writable[h.ID]
				if h.View || h.Control {
					result = append(result, h.computer)
				}
				break
			}
		}
	}
	return user, result, nil
}
