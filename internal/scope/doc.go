// Package scope implements the single outbound scope gate used by all network
// operations in jsmine. It restricts requests—including HTTP redirects—to the
// target host and explicitly allowed hosts, rejecting out-of-scope destinations.
package scope
