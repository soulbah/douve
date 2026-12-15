package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/soulbah/douve/internal/policy"
	"github.com/soulbah/douve/internal/proxy"
)

var version = "dev"

type cliOptions struct {
	configPath  string
	url         string
	authEnv     string
	listen      string
	listenAuth  string
	help        bool
	showVersion bool
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runWithIO(args, os.Stdin, os.Stdout, os.Stderr, os.Environ(), version, ctx)
}

func runWithIO(args []string, stdin io.ReadCloser, stdout io.WriteCloser, stderr io.Writer, hostEnv []string, productVersion string, ctx context.Context) int {
	if len(args) > 0 && args[0] == "check" {
		return checkConfig(args[1:], stdout, stderr, hostEnv)
	}

	options, command, hasSeparator, err := parseArgs(args)
	if err != nil {
		fmt.Fprintln(stderr, err)
		writeUsage(stderr)
		return 2
	}
	if options.help {
		if options.showVersion || options.configPath != "" || options.url != "" || options.authEnv != "" || options.listen != "" || options.listenAuth != "" || hasSeparator {
			fmt.Fprintln(stderr, "invalid command-line options")
			return 2
		}
		writeUsage(stdout)
		return 0
	}
	if options.showVersion {
		if options.configPath != "" || options.url != "" || options.authEnv != "" || options.listen != "" || options.listenAuth != "" || hasSeparator {
			fmt.Fprintln(stderr, "invalid command-line options")
			return 2
		}
		fmt.Fprintln(stdout, "douve "+productVersion)
		return 0
	}
	if (options.url == "" && (!hasSeparator || len(command) == 0 || command[0] == "" || options.authEnv != "")) ||
		(options.url != "" && hasSeparator) {
		fmt.Fprintln(stderr, "choose one upstream URL or a command following --")
		writeUsage(stderr)
		return 2
	}
	if (options.listen == "") != (options.listenAuth == "") {
		fmt.Fprintln(stderr, "HTTP listening requires an address and a dedicated authentication variable")
		return 2
	}

	var config *policy.Config
	if options.configPath != "" {
		config, err = policy.LoadFile(options.configPath)
		if err != nil {
			writeConfigError(stderr, err)
			return 2
		}
	}
	if err := proxy.Run(ctx, proxy.Options{
		Config:        config,
		Command:       command,
		URL:           options.url,
		AuthEnv:       options.authEnv,
		Listen:        options.listen,
		ListenAuthEnv: options.listenAuth,
		HostEnv:       hostEnv,
		Stdin:         stdin,
		Stdout:        stdout,
		Stderr:        stderr,
		Version:       productVersion,
	}); err != nil {
		switch {
		case errors.Is(err, proxy.ErrConfig):
			fmt.Fprintln(stderr, "invalid or unsupported configuration")
		case errors.Is(err, proxy.ErrUpstream):
			fmt.Fprintln(stderr, "upstream session failed")
		case errors.Is(err, proxy.ErrCatalog):
			fmt.Fprintln(stderr, "upstream tool catalog was rejected")
		case errors.Is(err, proxy.ErrDownstream):
			fmt.Fprintln(stderr, "downstream session failed")
		default:
			fmt.Fprintln(stderr, "proxy session failed")
		}
		return 1
	}
	return 0
}

func checkConfig(args []string, stdout, stderr io.Writer, hostEnv []string) int {
	if len(args) == 1 && args[0] == "--help" {
		writeCheckUsage(stdout)
		return 0
	}
	if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(stderr, "check requires exactly one explicit configuration file")
		writeCheckUsage(stderr)
		return 2
	}
	config, err := policy.LoadFile(args[0])
	if err != nil {
		writeConfigError(stderr, err)
		return 2
	}
	if err := proxy.ValidateConfig(config, hostEnv); err != nil {
		fmt.Fprintln(stderr, "configuration is not supported by this build")
		return 2
	}
	fmt.Fprintln(stdout, "configuration valid")
	return 0
}

func parseArgs(args []string) (cliOptions, []string, bool, error) {
	options := cliOptions{}
	separator := -1
	for i, arg := range args {
		if arg == "--" {
			separator = i
			break
		}
	}
	flags := args
	var command []string
	if separator >= 0 {
		flags = args[:separator]
		command = args[separator+1:]
	}
	configSet, urlSet, authSet, listenSet, listenAuthSet := false, false, false, false, false
	for i := 0; i < len(flags); i++ {
		arg := flags[i]
		switch {
		case arg == "--help":
			if options.help {
				return cliOptions{}, nil, false, errors.New("duplicate option")
			}
			options.help = true
		case arg == "--version":
			if options.showVersion {
				return cliOptions{}, nil, false, errors.New("duplicate option")
			}
			options.showVersion = true
		case arg == "--config" || strings.HasPrefix(arg, "--config="):
			if configSet {
				return cliOptions{}, nil, false, errors.New("duplicate option")
			}
			configSet = true
			value, next, ok := optionValue(flags, i, "--config")
			if !ok {
				return cliOptions{}, nil, false, errors.New("--config requires a value")
			}
			options.configPath = value
			i = next
		case arg == "--url" || strings.HasPrefix(arg, "--url="):
			if urlSet {
				return cliOptions{}, nil, false, errors.New("duplicate option")
			}
			urlSet = true
			value, next, ok := optionValue(flags, i, "--url")
			if !ok {
				return cliOptions{}, nil, false, errors.New("--url requires a value")
			}
			options.url = value
			i = next
		case arg == "--auth-env" || strings.HasPrefix(arg, "--auth-env="):
			if authSet {
				return cliOptions{}, nil, false, errors.New("duplicate option")
			}
			authSet = true
			value, next, ok := optionValue(flags, i, "--auth-env")
			if !ok {
				return cliOptions{}, nil, false, errors.New("--auth-env requires a value")
			}
			options.authEnv = value
			i = next
		case arg == "--listen" || strings.HasPrefix(arg, "--listen="):
			if listenSet {
				return cliOptions{}, nil, false, errors.New("duplicate option")
			}
			listenSet = true
			value, next, ok := optionValue(flags, i, "--listen")
			if !ok {
				return cliOptions{}, nil, false, errors.New("--listen requires a value")
			}
			options.listen = value
			i = next
		case arg == "--listen-auth-env" || strings.HasPrefix(arg, "--listen-auth-env="):
			if listenAuthSet {
				return cliOptions{}, nil, false, errors.New("duplicate option")
			}
			listenAuthSet = true
			value, next, ok := optionValue(flags, i, "--listen-auth-env")
			if !ok {
				return cliOptions{}, nil, false, errors.New("--listen-auth-env requires a value")
			}
			options.listenAuth = value
			i = next
		default:
			return cliOptions{}, nil, false, errors.New("unknown option or missing -- separator")
		}
	}
	return options, command, separator >= 0, nil
}

func optionValue(args []string, index int, name string) (string, int, bool) {
	arg := args[index]
	if value, ok := strings.CutPrefix(arg, name+"="); ok {
		return value, index, value != ""
	}
	if index+1 >= len(args) || args[index+1] == "" || strings.HasPrefix(args[index+1], "-") {
		return "", index, false
	}
	return args[index+1], index + 1, true
}

func writeConfigError(w io.Writer, err error) {
	if errors.Is(err, policy.ErrCustomRules) {
		fmt.Fprintln(w, "custom redaction rules are invalid")
		return
	}
	fmt.Fprintln(w, "configuration is invalid or unreadable")
}

func writeUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  douve [--config FILE] [--listen ADDRESS --listen-auth-env NAME] -- <server> [args...]
  douve [--config FILE] [--listen ADDRESS --listen-auth-env NAME] [--auth-env NAME] --url URL
  douve check FILE
  douve check --help
  douve --version
  douve --help

Examples:
  douve check policy.yaml
  douve --config policy.yaml -- ./mcp-server --stdio
  douve -- ./mcp-server --stdio
  douve --auth-env MCP_TOKEN --url https://mcp.example.com/mcp
  douve --listen 127.0.0.1:8080 --listen-auth-env DOUVE_HTTP_TOKEN -- ./mcp-server

Without --config, all discovered tools are eligible and no business allowlist
is applied; bounded sanitization still applies. With a policy, tools.allow is
an allowlist; an empty list denies every tool. This program is not an
operating-system sandbox.`)
}

func writeCheckUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  douve check FILE
  douve check --help

Validate one explicit policy file without starting an upstream server.
For a file name beginning with "-", prefix it with "./".`)
}
