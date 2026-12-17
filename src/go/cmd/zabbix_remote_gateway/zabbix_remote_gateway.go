/*
** Copyright (C) 2001-2026 Zabbix SIA
**
** This program is free software: you can redistribute it and/or modify it under the terms of
** the GNU Affero General Public License as published by the Free Software Foundation, version 3.
**
** This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
** without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
** See the GNU Affero General Public License for more details.
**
** You should have received a copy of the GNU Affero General Public License along with this program.
** If not, see <https://www.gnu.org/licenses/>.
**/

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"golang.zabbix.com/agent2/internal/remotegw"
	"golang.zabbix.com/agent2/pkg/version"
	"golang.zabbix.com/sdk/conf"
	"golang.zabbix.com/sdk/log"
	"golang.zabbix.com/sdk/zbxflag"
)

const usageMessageFormat = //
`Usage of Zabbix remote desktop gateway:
  %[1]s [-c config-file]
  %[1]s [-c config-file] -T
  %[1]s -h
  %[1]s -V

Options:
%[2]s
`

var (
	confDefault     string
	applicationName string
)

func main() {
	var (
		confFlag       string
		helpFlag       bool
		testConfigFlag bool
		versionFlag    bool
		options        remotegw.Options
	)

	version.Init(applicationName)

	f := zbxflag.Flags{
		&zbxflag.StringFlag{
			Flag: zbxflag.Flag{
				Name:        "config",
				Shorthand:   "c",
				Description: fmt.Sprintf("Path to the configuration file (default: %q)", confDefault),
			},
			Default: confDefault,
			Dest:    &confFlag,
		},
		&zbxflag.BoolFlag{
			Flag: zbxflag.Flag{
				Name:        "test-config",
				Shorthand:   "T",
				Description: "Validate configuration file and exit",
			},
			Default: false,
			Dest:    &testConfigFlag,
		},
		&zbxflag.BoolFlag{
			Flag: zbxflag.Flag{
				Name:        "help",
				Shorthand:   "h",
				Description: "Display this help message",
			},
			Default: false,
			Dest:    &helpFlag,
		},
		&zbxflag.BoolFlag{
			Flag: zbxflag.Flag{
				Name:        "version",
				Shorthand:   "V",
				Description: "Print program version and exit",
			},
			Default: false,
			Dest:    &versionFlag,
		},
	}

	f.Register(flag.CommandLine)

	flag.Usage = func() {
		fmt.Printf(usageMessageFormat, os.Args[0], f.Usage())
	}

	flag.Parse()

	if helpFlag {
		flag.Usage()
		os.Exit(0)
	}

	if versionFlag {
		version.Display(nil)
		os.Exit(0)
	}

	if testConfigFlag {
		if confFlag == "" {
			fmt.Fprintf(os.Stderr, "cannot validate configuration file: %s\n", "it was not specified")
			os.Exit(1)
		}

		fmt.Printf("Validating configuration file \"%s\"\n", confFlag)
	}

	err := conf.Load(confFlag, &options)
	if err != nil {
		fatalExit(&options, "", err)
	}

	err = options.Validate()
	if err != nil {
		fatalExit(&options, "invalid configuration", err)
	}

	if testConfigFlag {
		fmt.Println("Validation successful")
		os.Exit(0)
	}

	err = initLog(&options)
	if err != nil {
		fatalExit(&options, "cannot initialize logger", err)
	}

	gw, err := remotegw.New(options)
	if err != nil {
		fatalExit(&options, "cannot start", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Infof("starting Zabbix remote desktop gateway")

	err = gw.Run(ctx)
	if err != nil {
		fatalExit(&options, "gateway failed", err)
	}

	farewell := "Zabbix remote desktop gateway stopped."
	log.Infof(farewell)

	if options.LogType != "console" {
		fmt.Println(farewell)
	}
}

func initLog(options *remotegw.Options) error {
	logType := map[string]int{"system": log.System, "console": log.Console, "file": log.File}[options.LogType]

	levels := []int{log.Info, log.Crit, log.Err, log.Warning, log.Debug, log.Trace}

	return log.NewWithOptions(log.NewOptions().
		WithLogType(logType).
		WithLevel(levels[options.DebugLevel]).
		WithFilename(options.LogFile).
		WithSyslogName("zabbix_remote_gateway").
		WithFileSize(options.LogFileSize))
}

func fatalExit(options *remotegw.Options, message string, err error) {
	if message == "" {
		message = err.Error()
	} else {
		message = fmt.Sprintf("%s: %s", message, err.Error())
	}

	if options.LogType == "file" && log.DefaultLogger != nil {
		log.Critf("%s", message)
	}

	fmt.Fprintf(os.Stderr, "zabbix_remote_gateway [%d]: ERROR: %s\n", os.Getpid(), message)
	os.Exit(1)
}
