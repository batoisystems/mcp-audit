package cli

import (
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/batoisystems/mcp-audit/internal/sbom"
)

func runSBOM(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("path", ".", "path to inspect")
	format := fs.String("format", "cyclonedx", "SBOM format: cyclonedx")
	outPath := fs.String("out", "", "output file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *format != "cyclonedx" && *format != "json" {
		fmt.Fprintf(stderr, "unsupported SBOM format %q\n", *format)
		return 2
	}
	bom, err := sbom.Generate(*path, time.Now())
	if err != nil {
		fmt.Fprintf(stderr, "failed to generate SBOM: %v\n", err)
		return 2
	}
	output := stdout
	var file *os.File
	if *outPath != "" {
		file, err = createOutputFile(*outPath)
		if err != nil {
			fmt.Fprintf(stderr, "failed to create SBOM: %v\n", err)
			return 2
		}
		defer file.Close()
		output = file
	}
	if err := sbom.WriteJSON(bom, output); err != nil {
		fmt.Fprintf(stderr, "failed to write SBOM: %v\n", err)
		return 2
	}
	return 0
}
