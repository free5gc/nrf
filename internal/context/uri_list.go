package context

// UriList is the NFListRetrieval response (TS 29.510 clause 6.1.6.2.25).
// Omit _links for an empty list; always report totalItemCount, including zero.
type UriList struct {
	Link           *Links `json:"_links,omitempty"`
	TotalItemCount int    `json:"totalItemCount"`
}
