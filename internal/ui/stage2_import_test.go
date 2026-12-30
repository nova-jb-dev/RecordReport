package ui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestStage2_ClientDNSHostCRUDAndEstateSearch(t *testing.T) {
	env := newUITestEnv(t)

	created, err := env.dash.CreateClient("Northgate Motors", "Change window: Thu", "Cloudflare")
	if err != nil {
		t.Fatalf("CreateClient: %v", err)
	}
	if created.DNSHost != "Cloudflare" || created.Notes != "Change window: Thu" {
		t.Fatalf("unexpected created client: %+v", created)
	}

	est, err := env.dash.GetEstate()
	if err != nil {
		t.Fatalf("GetEstate: %v", err)
	}
	found := false
	for _, grp := range est.Groups {
		if grp.ID == created.ID {
			found = true
			if grp.DNSHost != "Cloudflare" {
				t.Fatalf("Estate group DNSHost = %q, want Cloudflare", grp.DNSHost)
			}
		}
	}
	if !found {
		t.Fatal("created client missing from Estate")
	}

	updated, err := env.dash.UpdateClient(created.ID, "Northgate Motors Ltd", "Updated notes", "Route 53")
	if err != nil {
		t.Fatalf("UpdateClient: %v", err)
	}
	if updated.DNSHost != "Route 53" || updated.Notes != "Updated notes" {
		t.Fatalf("unexpected updated client: %+v", updated)
	}

	det, err := env.dash.GetClient(created.ID)
	if err != nil {
		t.Fatalf("GetClient: %v", err)
	}
	if det.DNSHost != "Route 53" || det.Name != "Northgate Motors Ltd" {
		t.Fatalf("ClientDetailDTO mismatch: %+v", det)
	}
}

func TestStage2_SaveTemplateAndImportDomainsWithClients(t *testing.T) {
	env := newUITestEnv(t)

	// 1. Save template via native Save dialog.
	tplPath := filepath.Join(t.TempDir(), "template.csv")
	env.host.saveFile = tplPath
	saved, err := env.chk.SaveDomainImportTemplate()
	if err != nil {
		t.Fatalf("SaveDomainImportTemplate: %v", err)
	}
	if saved != tplPath {
		t.Fatalf("saved path = %q, want %q", saved, tplPath)
	}
	// #nosec G304 -- reading temp file created by test.
	tplBytes, err := os.ReadFile(tplPath)
	if err != nil {
		t.Fatalf("read template: %v", err)
	}
	if !strings.Contains(string(tplBytes), "domain,client,dns_host,notes") {
		t.Fatalf("template missing expected header: %s", string(tplBytes))
	}

	// 2. Seed one existing client with notes already populated (blank DNS host) and one existing domain under another client.
	existingClient, err := env.dash.CreateClient("Existing Co", "Keep existing notes", "")
	if err != nil {
		t.Fatalf("CreateClient existing: %v", err)
	}
	otherClient, err := env.dash.CreateClient("Other Co", "Original notes", "Original Host")
	if err != nil {
		t.Fatalf("CreateClient other: %v", err)
	}
	if _, err := env.st.CreateDomain(env.ctx, otherClient.ID, "conflict.example", "conflict.example"); err != nil {
		t.Fatalf("seed conflict domain: %v", err)
	}

	// 3. Create structured CSV with new client (host + notes), existing client (fills blank host, preserves notes),
	// conflict domain, and blank-client domain.
	csvContent := strings.Join([]string{
		"domain,client,dns_host,notes",
		"alpha.example,New Client A,Cloudflare,Managed via portal",
		"beta.example,New Client A,,",
		"gamma.example,existing co,DNS Made Easy,Should Not Overwrite",
		"conflict.example,New Client A,,",
		"loose.example,,,",
		"bad_domain,New Client A,,",
	}, "\n")
	csvPath := filepath.Join(t.TempDir(), "import.csv")
	if err := os.WriteFile(csvPath, []byte(csvContent), 0o600); err != nil {
		t.Fatalf("write import csv: %v", err)
	}
	env.host.openFile = csvPath

	preview, err := env.chk.OpenDomainImportFile()
	if err != nil {
		t.Fatalf("OpenDomainImportFile: %v", err)
	}
	if !preview.Structured || len(preview.Rows) != 5 || len(preview.Rejected) != 1 {
		t.Fatalf("unexpected preview counts: structured=%v rows=%d rejected=%d", preview.Structured, len(preview.Rows), len(preview.Rejected))
	}
	if preview.UnassignedCount != 1 {
		t.Fatalf("UnassignedCount = %d, want 1", preview.UnassignedCount)
	}
	if len(preview.NewClients) != 1 || preview.NewClients[0].Name != "New Client A" || preview.NewClients[0].DNSHost != "Cloudflare" || preview.NewClients[0].Notes != "Managed via portal" {
		t.Fatalf("unexpected NewClients: %+v", preview.NewClients)
	}
	if len(preview.ExistingClients) != 1 || !preview.ExistingClients[0].WillFillDNSHost || preview.ExistingClients[0].WillFillNotes {
		t.Fatalf("unexpected ExistingClients: %+v", preview.ExistingClients)
	}

	// 4. Execute import and verify client creation, assignment, preserved notes, and conflict flag.
	sum, err := env.chk.ImportDomainsFromFile(ImportDomainsFileRequest{
		FallbackClientID: 0, // Unassigned
		Rows:             preview.Rows,
	})
	if err != nil {
		t.Fatalf("ImportDomainsFromFile: %v", err)
	}
	if sum.Total != 5 {
		t.Fatalf("summary Total = %d, want 5", sum.Total)
	}

	newCl, err := env.st.GetClientByName(env.ctx, "New Client A")
	if err != nil {
		t.Fatalf("GetClientByName New Client A: %v", err)
	}
	if newCl.DNSHost != "Cloudflare" || newCl.Notes != "Managed via portal" {
		t.Fatalf("new client metadata mismatch: %+v", newCl)
	}

	updatedExisting, err := env.st.GetClient(env.ctx, existingClient.ID)
	if err != nil {
		t.Fatalf("GetClient existing: %v", err)
	}
	if updatedExisting.DNSHost != "DNS Made Easy" || updatedExisting.Notes != "Keep existing notes" {
		t.Fatalf("existing client should fill blank host and preserve existing notes: %+v", updatedExisting)
	}

	alphaDom, err := env.st.GetDomainByFQDN(env.ctx, "alpha.example")
	if err != nil || alphaDom.ClientID != newCl.ID {
		t.Fatalf("alpha.example clientId = %d, want %d (err=%v)", alphaDom.ClientID, newCl.ID, err)
	}
	gammaDom, err := env.st.GetDomainByFQDN(env.ctx, "gamma.example")
	if err != nil || gammaDom.ClientID != existingClient.ID {
		t.Fatalf("gamma.example clientId = %d, want %d (err=%v)", gammaDom.ClientID, existingClient.ID, err)
	}
	unassigned, _ := env.st.UnassignedClient(env.ctx)
	looseDom, err := env.st.GetDomainByFQDN(env.ctx, "loose.example")
	if err != nil || looseDom.ClientID != unassigned.ID {
		t.Fatalf("loose.example clientId = %d, want Unassigned %d (err=%v)", looseDom.ClientID, unassigned.ID, err)
	}

	// Conflict domain stays under Other Co and reports TargetClientID = New Client A.
	var conflictRes *CheckDomainResultDTO
	for i := range sum.Results {
		if sum.Results[i].FQDN == "conflict.example" {
			conflictRes = &sum.Results[i]
			break
		}
	}
	if conflictRes == nil || !conflictRes.AlreadyInOtherClient || conflictRes.ClientID != otherClient.ID || conflictRes.TargetClientID != newCl.ID || conflictRes.TargetClientName != "New Client A" {
		t.Fatalf("unexpected conflict result: %+v", conflictRes)
	}
}
