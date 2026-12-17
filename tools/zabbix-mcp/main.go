// SPDX-License-Identifier: AGPL-3.0-only
// Command zabbix-mcp connects one local MCP client to one Zabbix API identity.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fields = map[string]any
type api struct {
	endpoint, token string
	client          *http.Client
}

func newAPI(endpoint, token string) (*api, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || token == "" ||
		(u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1" || u.Hostname() == "::1"))) {
		return nil, errors.New("set ZABBIX_API_URL to the HTTPS API endpoint (HTTP only on loopback) and ZABBIX_API_TOKEN")
	}
	return &api{endpoint, token, &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (a *api) call(ctx context.Context, method string, in fields, out any) error {
	body, err := json.Marshal(fields{"jsonrpc": "2.0", "id": 1, "method": method, "params": in})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", a.endpoint, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid API endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := a.client.Do(req)
	if err != nil {
		return fmt.Errorf("%s: request failed; check connectivity and verify state before retrying writes", method)
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return fmt.Errorf("%s: HTTP %d", method, res.StatusCode)
	}
	var reply struct {
		Result json.RawMessage
		Error  *struct{ Code int }
	}
	if json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&reply) != nil {
		return errors.New("invalid or oversized API response")
	}
	if reply.Error != nil {
		return fmt.Errorf("%s: Zabbix error %d; check privileges, parameters and duplicate names", method, reply.Error.Code)
	}
	if len(reply.Result) == 0 || string(reply.Result) == "null" || json.Unmarshal(reply.Result, out) != nil {
		return errors.New("invalid Zabbix result")
	}
	return nil
}

func tool[T any](s *mcp.Server, name, description string, read bool, fn func(context.Context, T) (fields, error)) {
	additive := false
	mcp.AddTool(s, &mcp.Tool{Name: name, Description: description, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: read, DestructiveHint: &additive}},
		func(ctx context.Context, _ *mcp.CallToolRequest, in T) (*mcp.CallToolResult, any, error) {
			ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
			defer cancel()
			result, err := fn(ctx, in)
			if err != nil {
				return nil, nil, err
			}
			data, err := json.Marshal(result)
			if err != nil {
				return nil, nil, err
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}, StructuredContent: result}, nil, nil
		})
}

func (a *api) server(write bool) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "zabbix-mcp", Version: "1.0.0"}, nil)
	tool(s, "zabbix_report", "Сводка за период: новые инциденты, открытые проблемы и ошибки мониторинга сейчас.", true, a.report)
	tool(s, "zabbix_incidents", "Инциденты за период с хостами, важностью и ID события восстановления.", true, a.incidents)
	for name, desc := range map[string]string{
		"problems":  "Открытые проблемы триггеров по убыванию ID события.",
		"errors":    "Неподдерживаемые элементы данных с ошибками опроса.",
		"hosts":     "Устройства и их идентификаторы.",
		"groups":    "Группы устройств для создания хоста.",
		"templates": "Шаблоны мониторинга для подключения к хосту.",
	} {
		tool(s, "zabbix_"+name, desc, true, func(ctx context.Context, q query) (fields, error) { return a.list(ctx, name, q) })
	}
	if write {
		tool(s, "zabbix_create_device", "Создать хост с интерфейсом Zabbix Agent. Вызывать только по явной просьбе пользователя. Агент на компьютер не устанавливается.", false, a.create)
	}
	return s
}

func readToken(token, path string) (string, error) {
	if path == "" {
		return strings.TrimSpace(token), nil
	}
	if token != "" {
		return "", errors.New("set only one of ZABBIX_API_TOKEN and ZABBIX_API_TOKEN_FILE")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("cannot open ZABBIX_API_TOKEN_FILE")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("token must be a private regular file (chmod 600)")
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) > 4096 || len(bytes.TrimSpace(data)) == 0 {
		return "", errors.New("invalid token file")
	}
	return strings.TrimSpace(string(data)), nil
}

func main() {
	config := flag.Bool("print-config", false, "print MCP client JSON without credentials")
	flag.Parse()
	endpoint := os.Getenv("ZABBIX_API_URL")
	path := os.Getenv("ZABBIX_API_TOKEN_FILE")
	write := os.Getenv("ZABBIX_MCP_ALLOW_CREATE") == "1"
	if *config {
		exe, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		if endpoint == "" {
			endpoint = "http://127.0.0.1:18080/api_jsonrpc.php"
		}
		if _, err := newAPI(endpoint, "check"); err != nil {
			log.Fatal(err)
		}
		env := fields{"ZABBIX_API_URL": endpoint, "ZABBIX_MCP_ALLOW_CREATE": "0"}
		if write {
			env["ZABBIX_MCP_ALLOW_CREATE"] = "1"
		}
		if path != "" {
			env["ZABBIX_API_TOKEN_FILE"] = path
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(fields{"mcpServers": fields{"zabbix": fields{"command": exe, "env": env}}}); err != nil {
			log.Fatal(err)
		}
		return
	}
	token, err := readToken(os.Getenv("ZABBIX_API_TOKEN"), path)
	if err != nil {
		log.Fatal(err)
	}
	a, err := newAPI(endpoint, token)
	if err != nil {
		log.Fatal(err)
	}
	if err = a.server(write).Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
