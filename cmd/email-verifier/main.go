// Command email-verifier checks whether email addresses can receive mail: syntax, domain,
// mail servers, disposable domains, and an SMTP RCPT TO probe that never sends a message.
// Run it with --help for the options.
package main

import (
	"os"

	"github.com/coreyhaines31/go-email-verifier/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
