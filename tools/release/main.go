// Command release supports the repository's release workflow.
package main

import (
	"fmt"
	"os"
	"time"
)

func main() {
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "notices":
		err = writeNotices(os.Args[2])
		if err != nil {
			err = fmt.Errorf("unable to collect dependency notices")
		}
	case len(os.Args) == 2 && os.Args[1] == "check-publication":
		err = checkPublication()
	case len(os.Args) == 2 && os.Args[1] == "check-title":
		if !validScopedSubject(os.Getenv("DOUVE_SUBJECT")) {
			err = fmt.Errorf("title must use type(scope): subject")
		}
	case len(os.Args) == 2 && os.Args[1] == "preview":
		err = preview()
	case len(os.Args) == 3 && os.Args[1] == "plan":
		var tag string
		var resume bool
		tag, resume, err = plan(os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_SHA"), os.Args[2], time.Now())
		if err == nil {
			err = writePlanOutput(tag, resume)
		}
	case len(os.Args) == 6 && os.Args[1] == "publish":
		if os.Args[5] != "true" && os.Args[5] != "false" {
			err = fmt.Errorf("invalid release state")
		} else {
			err = publish(os.Getenv("GITHUB_REPOSITORY"), os.Getenv("GITHUB_SHA"), os.Args[2], os.Args[3], os.Args[4], os.Args[5] == "true")
		}
	default:
		err = fmt.Errorf("invalid release command")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
