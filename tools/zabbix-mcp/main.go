// SPDX-License-Identifier: AGPL-3.0-only
// Command zabbix-mcp connects one local MCP client to the Zabbix database.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"log"
	"os"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type fields = map[string]any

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

func (z *zbx) server(write bool) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "zabbix-mcp", Version: "2.0.0"}, nil)
	tool(s, "zabbix_report", "Сводка за период: новые инциденты, открытые проблемы и ошибки мониторинга сейчас.", true, z.report)
	tool(s, "zabbix_incidents", "Инциденты за период с хостами, важностью и ID события восстановления.", true, z.incidents)
	for name, desc := range map[string]string{
		"problems":  "Открытые проблемы триггеров по убыванию ID события.",
		"errors":    "Неподдерживаемые элементы данных с ошибками опроса.",
		"hosts":     "Устройства и их идентификаторы.",
		"groups":    "Группы устройств для создания хоста.",
		"templates": "Шаблоны мониторинга (только просмотр).",
	} {
		tool(s, "zabbix_"+name, desc, true, func(ctx context.Context, q query) (fields, error) { return z.list(ctx, name, q) })
	}
	if write {
		tool(s, "zabbix_create_device", "Создать хост с интерфейсом Zabbix Agent в одной группе, без шаблонов. Вызывать только по явной просьбе пользователя. Агент на компьютер не устанавливается.", false, z.create)
	}
	return s
}

func main() {
	config := flag.Bool("print-config", false, "print MCP client JSON without credentials")
	flag.Parse()
	path := os.Getenv("ZABBIX_MCP_DB_FILE")
	write := os.Getenv("ZABBIX_MCP_ALLOW_CREATE") == "1"
	if path == "" {
		log.Fatal("set ZABBIX_MCP_DB_FILE to a private JSON file with the Zabbix database connection")
	}
	if *config {
		exe, err := os.Executable()
		if err != nil {
			log.Fatal(err)
		}
		if _, err := readConfig(path); err != nil {
			log.Fatal(err)
		}
		env := fields{"ZABBIX_MCP_DB_FILE": path, "ZABBIX_MCP_ALLOW_CREATE": "0"}
		if write {
			env["ZABBIX_MCP_ALLOW_CREATE"] = "1"
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(fields{"mcpServers": fields{"zabbix": fields{"command": exe, "env": env}}}); err != nil {
			log.Fatal(err)
		}
		return
	}
	z, err := open(path)
	if err != nil {
		log.Fatal(err)
	}
	defer z.db.Close()
	if err = z.server(write).Run(context.Background(), &mcp.StdioTransport{}); err != nil {
		log.Fatal(err)
	}
}
