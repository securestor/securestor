package main

import (
	"fmt"
	"io"
	"os"

	"github.com/google/uuid"
	"github.com/spf13/cobra"

	"github.com/securestor/securestor/internal/promotion/proof"
	"github.com/securestor/securestor/internal/replicate/receipt"
)

func newVerifyRecallCmd() *cobra.Command {
	var keyFile, tenantID string
	cmd := &cobra.Command{
		Use:   "verify-recall RECEIPT",
		Short: "Check offline a receipt that copies were removed from the replication targets",
		Long: `Check the receipt of a copy recall without contacting SecureStor: the signature
and the tenant. It then prints what the receipt says, with its limits.

Exits 0 only when the receipt is genuine. A receipt says what was true when it
was signed: copying may have been turned on again later.`,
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
			doc, err := io.ReadAll(io.LimitReader(f, proof.MaxBytes+1))
			if err != nil {
				return err
			}
			r, _, err := receipt.Verify(doc, keys)
			if err != nil {
				return err
			}
			if r.TenantID != tenant {
				return fmt.Errorf("the receipt is from another tenant (%s)", r.TenantID)
			}
			const day = "2006-01-02 15:04:05 MST"
			out := cmd.OutOrStdout()
			what := "all repositories"
			if r.RepositoryID != nil {
				what = fmt.Sprintf("repository %q (%s)", r.RepositoryName, r.RepositoryID)
			}
			fmt.Fprintf(out, "verified: copies of %s were removed, finished on %s\n", what, r.FinishedAt.Format(day))
			for _, t := range r.Targets {
				fmt.Fprintf(out, "- %q (%s %q): %d files and %d older versions removed; nothing left on %s\n",
					t.Name, t.Kind, t.Location, t.FilesRemoved, t.VersionsRemoved, t.CheckedAt.Format(day))
				if t.OlderVersions == receipt.VersionsNotChecked {
					fmt.Fprintln(out, "  note: the store does not say whether it keeps older versions")
				}
				if t.Note != "" {
					fmt.Fprintf(out, "  note: %q\n", t.Note)
				}
			}
			if len(r.Targets) == 0 {
				fmt.Fprintln(out, "- no replication targets were set up")
			}
			fmt.Fprintln(out, "What the receipt does not say:")
			for _, l := range r.Limits {
				fmt.Fprintf(out, "- %q\n", l)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&keyFile, "key", "", "the public keys (from `promotion-keys`)")
	cmd.Flags().StringVar(&tenantID, "tenant-id", "", "the tenant the receipt must be from (default: the one the key file names)")
	_ = cmd.MarkFlagRequired("key")
	return cmd
}
