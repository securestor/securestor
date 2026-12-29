package monitoring

import "github.com/google/uuid"

// ExposedRelease is a product release that contains an exposed artifact. The
// duty to report does not depend on support, so releases whose support has
// ended count like any other.
type ExposedRelease struct {
	ProductID uuid.UUID `json:"product_id"`
	ReleaseID uuid.UUID `json:"release_id"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Status    string    `json:"status"` // planned, released or withdrawn
}

// ReleasesOf lists the releases of a group's artifacts, each once.
func ReleasesOf(group []Exposure) []ExposedRelease {
	seen := map[uuid.UUID]bool{}
	var out []ExposedRelease
	for _, e := range group {
		for _, r := range e.Products {
			if !seen[r.ReleaseID] {
				seen[r.ReleaseID] = true
				out = append(out, r)
			}
		}
	}
	return out
}

// groupByProduct puts exposures to the same vulnerability together when their
// artifacts share a product, directly or through another artifact. An artifact
// without a product stays alone. The order is kept.
func groupByProduct(exposures []Exposure) [][]Exposure {
	type key struct {
		tenant, product uuid.UUID
		cve             string
	}
	parent := make([]int, len(exposures))
	var root func(i int) int
	root = func(i int) int {
		if parent[i] != i {
			parent[i] = root(parent[i])
		}
		return parent[i]
	}
	first := map[key]int{}
	for i, e := range exposures {
		parent[i] = i
		for _, r := range e.Products {
			k := key{e.TenantID, r.ProductID, e.CVEID}
			if j, ok := first[k]; ok {
				a, b := root(i), root(j)
				parent[max(a, b)] = min(a, b)
			} else {
				first[k] = i
			}
		}
	}
	at := map[int]int{} // root to its place in out
	var out [][]Exposure
	for i, e := range exposures {
		r := root(i)
		n, ok := at[r]
		if !ok {
			n = len(out)
			at[r] = n
			out = append(out, nil)
		}
		out[n] = append(out[n], e)
	}
	return out
}
