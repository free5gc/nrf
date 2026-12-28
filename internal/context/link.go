/*
 * NRF UriList
 */

package context

type Links struct {
	Self Item   `json:"self" bson:"self"`
	Item []Item `json:"item,omitempty" bson:"item,omitempty"`
}
