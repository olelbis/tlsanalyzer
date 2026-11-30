package analyzer_test

import (
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/olelbis/tlsanalyzer/analyzer"
	"github.com/olelbis/tlsanalyzer/policy"
	"github.com/olelbis/tlsanalyzer/starttls"
)

func ExampleDefaultOptions() {
	opts := analyzer.DefaultOptions("example.com")
	opts.ServerName = "example.com"
	opts.MinVersion = tls.VersionTLS12
	opts.PolicyConfig = policy.Config{Name: policy.NameModern}

	_ = opts
}

func ExampleRun() {
	opts := analyzer.DefaultOptions("example.com")
	opts.Timeout = 3 * time.Second
	opts.MinVersion = tls.VersionTLS12

	result, err := analyzer.Run(opts, analyzer.Hooks{
		VersionStart: func(versionName string, _ uint16, _ bool) {
			fmt.Printf("trying %s\n", versionName)
		},
	})
	if err != nil {
		var hookErr *analyzer.HookError
		if errors.As(err, &hookErr) {
			fmt.Printf("hook failed at %s\n", hookErr.Stage)
			return
		}
		fmt.Println(err)
		return
	}
	fmt.Println(len(result.Results))
}

func ExampleOptions_keyExchange() {
	opts := analyzer.DefaultOptions("mail.example.com")
	opts.Port = starttls.DefaultPort(starttls.SMTP)
	opts.StartTLS = starttls.SMTP
	opts.EnumGroups = true
	opts.PolicyConfig = policy.Config{
		FailOn:             []string{policy.CheckWeakCurve, policy.CheckWeakDH},
		RequirePostQuantum: true,
	}

	fmt.Println(opts.Port, opts.StartTLS)
	// Output: 25 smtp
}
