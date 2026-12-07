package kms

import "embed"

//go:embed web/home.html
var homePage []byte

//go:embed web/consent.html
var consentPage []byte

//go:embed web/login.html
var loginPage []byte

//go:embed web/docs.html
var docsPage []byte

//go:embed web/favicon.svg
var faviconSVG []byte

//go:embed openapi.json
var openapiSpec []byte

//go:embed web/rapidoc
var docsAssetsFS embed.FS
