package alerts

import (
	"fmt"
	"strings"
)

// Artifact is one of the artifacts an alert is about.
type Artifact struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Type    string `json:"type,omitempty"`
}

// Product is a product release that contains one of them.
type Product struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
	Status  string `json:"status"` // planned, released or withdrawn
}

const statusPlanned, statusWithdrawn = "planned", "withdrawn"

// How many names a text and a title show. The webhook has all of them.
const maxNamed, maxInTitle = 10, 3

// list joins names, and counts those after the first max.
func list(names []string, max int) string {
	if len(names) > max {
		return fmt.Sprintf("%s and %d more", strings.Join(names[:max], ", "), len(names)-max)
	}
	return strings.Join(names, ", ")
}

// releases names the releases on the market, or those only planned.
func releases(ev Event, planned bool) []string {
	var out []string
	for _, p := range ev.Products {
		if (p.Status == statusPlanned) != planned {
			continue
		}
		name := strings.Join(strings.Fields(p.Name+" "+p.Version), " ")
		if p.Status == statusWithdrawn {
			name += " (withdrawn)"
		}
		out = append(out, name)
	}
	return out
}

func artifactNames(ev Event) []string {
	if len(ev.Artifacts) == 0 {
		return []string{artifactLabel(ev)}
	}
	names := make([]string, len(ev.Artifacts))
	for i, a := range ev.Artifacts {
		names[i] = artifactLabel(Event{ArtifactID: a.ID, ArtifactName: a.Name, Version: a.Version, ArtifactType: a.Type})
	}
	return names
}

// ArtifactList names the artifacts an alert is about.
func ArtifactList(ev Event) string { return list(artifactNames(ev), maxNamed) }

// ExploitedIn says in a few words where an exploited vulnerability is: in which
// products that are out, or else in which artifact.
func ExploitedIn(ev Event) string {
	if out := releases(ev, false); len(out) > 0 {
		return list(out, maxInTitle)
	}
	return list(artifactNames(ev), 1)
}

// ProductsText says which product releases contain the artifacts. Without one it
// does not call them harmless: SecureStor only knows the products recorded in it.
func ProductsText(ev Event) string {
	out, planned := releases(ev, false), releases(ev, true)
	text := "Released products that contain it: " + list(out, maxNamed) + "."
	if len(out) == 0 {
		text = "It is in no released product that is recorded in SecureStor. It can still be in one that is not recorded, so check where it was used."
	}
	if len(planned) > 0 {
		text += " Planned releases that contain it: " + list(planned, maxNamed) + "."
	}
	return text
}
