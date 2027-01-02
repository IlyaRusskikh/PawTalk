//go:build !pawtalk_f8_issuer_qa

package main

// Ordinary builds cannot activate the F8 route through launch environment.
const relayF8IssuerQAQualified = false
