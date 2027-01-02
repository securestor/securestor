package main

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/securestor/securestor/internal/promotion/proof"
	"github.com/securestor/securestor/internal/zones/report"
)

func newVerifyStorageReportCmd() *cobra.Command {
	var keyFile, tenantID, csvFile string
	cmd := &cobra.Command{
		Use:   "verify-storage-report REPORT",
		Short: "Check offline a report that says where files are stored",
		Long: `Check a signed storage report (the JSON file, not the PDF) without contacting
SecureStor: the signature and the tenant. It then prints what the report says,
with its limits. --csv writes the list of files to a table.

Exits 0 only when the report is genuine. That does not mean that it is complete
or that nothing is wrong: read what it prints. A report says what was true when it
was signed.`,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			keyData, err := os.ReadFile(keyFile)
			if err != nil {
				return err
			}
			tenant, keys, err := proof.ReadKeyFile(keyData)
			if err != nil {
				return err
			}
			if tenantID != "" {
				if tenant, err = uuid.Parse(tenantID); err != nil {
					return fmt.Errorf("--tenant-id is not a valid ID")
				}
			}
			if tenant == uuid.Nil {
				return fmt.Errorf("the key file names no tenant: pass --tenant-id, because one key can sign for several tenants")
			}
			f, err := os.Open(args[0])
			if err != nil {
				return err
			}
			defer f.Close()
			doc, err := io.ReadAll(io.LimitReader(f, report.MaxBytes+1))
			if err != nil {
				return err
			}
			r, _, err := report.Verify(doc, keys)
			if err != nil {
				return err
			}
			if r.TenantID != tenant {
				return fmt.Errorf("the report is from another tenant (%s)", r.TenantID)
			}
			printStorageReport(cmd.OutOrStdout(), r)
			if csvFile == "" {
				return nil
			}
			out, err := os.OpenFile(csvFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				return err
			}
			if err := writeFileList(out, r); err != nil {
				out.Close()
				return err
			}
			return out.Close()
		},
	}
	cmd.Flags().StringVar(&keyFile, "key", "", "the public keys (from `promotion-keys`)")
	cmd.Flags().StringVar(&tenantID, "tenant-id", "", "the tenant the report must be from (default: the one the key file names)")
	cmd.Flags().StringVar(&csvFile, "csv", "", "write the list of files to this new file")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}

// printStorageReport quotes what comes from the report, so that it cannot send
// control codes to the terminal.
func printStorageReport(w io.Writer, r *report.Report) {
	day := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 MST") }
	say := func(format string, args ...any) { fmt.Fprintf(w, format+"\n", args...) }
	what := "all repositories"
	if r.RepositoryID != nil {
		what = fmt.Sprintf("repository %q (%s)", r.RepositoryName, r.RepositoryID)
	}
	say("verified: where the files of %s of %q were on %s", what, r.TenantName, day(r.CreatedAt))
	if r.Complete {
		say("The list of files is complete.")
	} else {
		say("INCOMPLETE:")
		for _, c := range r.Incomplete {
			text, ok := report.WhyIncomplete[c]
			if !ok {
				text = fmt.Sprintf("%q", c)
			}
			say("- %s", text)
		}
	}
	say("%d files, in %d storage zones:", r.FileCount, len(r.Zones))
	names := map[uuid.UUID]string{}
	var problems int64
	for _, z := range r.Zones {
		names[z.ID] = z.Name
		say("- %q: %q, %d files and %d copies", z.Name, z.Place, z.Files, z.Copies)
		for _, v := range [][2]string{{"region", z.Region}, {"server", z.Endpoint}, {"place, as stated and not checked", z.StatedPlace}} {
			if v[1] != "" {
				say("  %s: %q", v[0], v[1])
			}
		}
		if z.Confined {
			say("  files may not leave the zone")
		}
		switch {
		case z.Encrypted:
			say("  encrypted by the zone")
		case z.AppEncrypts:
			say("  encrypted by the application, not by the zone")
		default:
			say("  NOT encrypted by SecureStor")
		}
		if z.CopiesWaiting > 0 {
			say("  %d copies are not made yet", z.CopiesWaiting)
		}
		if z.OldFiles > 0 {
			say("  %d old files are not removed yet", z.OldFiles)
		}
		c := z.Check
		switch {
		case c == nil:
			say("  never checked")
		case c.State != "done" || c.FinishedAt == nil:
			say("  the check that began on %s did not finish", day(c.StartedAt))
		default:
			say("  last checked on %s: %d files damaged or missing, %d unknown files", day(*c.FinishedAt), c.Lost, c.Unknown+c.UnknownOwner)
			if !c.Listed {
				say("  the check did not look for unknown files")
			}
		}
		if c != nil {
			problems += c.Lost + c.Unknown + c.UnknownOwner
		}
	}
	for _, n := range r.Nodes {
		say("- storage node %q with copies, not recorded one by one: %q", n.Name, n.Place)
	}
	if problems > 0 {
		say("PROBLEMS: %d files are damaged, missing or unknown", problems)
	}
	for _, e := range r.Exceptions {
		say("exception on %s: %q, files of %q to %q, reason %q", day(e.At), e.Action, strings.Join(e.Repositories, ", "), e.To, e.Reason)
	}
	for _, m := range r.Moves {
		say("move on %s: %q from %q to %q, %q, reason %q", day(m.StartedAt), m.RepositoryName, m.From, m.To, m.State, m.Reason)
	}
	for _, c := range r.Changes {
		say("change of the rules on %s: zone %q, %q, reason %q", day(c.At), names[c.ZoneID], c.Action, c.Reason)
	}
	say("master key: %q", r.MasterKey)
	if r.BackupPlace != nil {
		say("backups, as stated on %s and not checked: %q", day(r.BackupPlace.At), r.BackupPlace.Text)
	}
	if a := r.AuditLog; a != nil {
		say("audit log: entry %d of %s, hash %s", a.Seq, day(a.CreatedAt), fmt.Sprintf("%q", a.EntryHash))
	}
	say("What the report does not say:")
	for _, l := range r.Limits {
		say("- %q", l)
	}
}

// writeFileList writes one line for each place of each file.
func writeFileList(w io.Writer, r *report.Report) error {
	zones, repos := map[uuid.UUID]string{}, map[uuid.UUID]string{}
	for _, z := range r.Zones {
		zones[z.ID] = z.Name
	}
	for _, v := range r.Repositories {
		repos[v.ID] = v.Name
	}
	since := func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	c := csv.NewWriter(w)
	line := func(v ...string) {
		for i := range v {
			// A spreadsheet would run a name that looks like a formula
			if v[i] != "" && strings.ContainsRune("=+-@\t\r", rune(v[i][0])) {
				v[i] = "'" + v[i]
			}
		}
		_ = c.Write(v) // Error has it
	}
	line("repository", "name", "version", "sha256", "size", "zone", "since", "what", "found")
	for _, f := range r.Files {
		row := func(zone uuid.UUID, at *time.Time, what, found string) {
			line(repos[f.RepositoryID], f.Name, f.Version, f.SHA256, fmt.Sprint(f.Size), zones[zone], since(at), what, found)
		}
		what := "file"
		if f.NotRecorded {
			what = "file, not recorded"
		}
		row(f.ZoneID, f.Since, what, f.Found)
		for _, v := range f.Copies {
			what := "copy"
			if v.Waiting {
				what = "copy, waiting"
			}
			row(v.ZoneID, v.Since, what, "")
		}
	}
	c.Flush()
	return c.Error()
}
