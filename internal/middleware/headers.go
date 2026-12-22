package middleware

import (
	"net/http"
)

// indexable are the pages a search engine may list: the app, what it
// protects and how, what a file gives away and the tool that cleans one, and
// the picture a shared link shows. Everything else is marked noindex — the
// verifier, whose verdict means something only live; the API; the code and
// assets behind the pages; and whatever is not found.
var indexable = map[string]bool{
	"/":                        true,
	"/ro.html":                 true,
	"/about.html":              true,
	"/about.ro.html":           true,
	"/guide.html":              true,
	"/guide.ro.html":           true,
	"/remove-metadata.html":    true,
	"/remove-metadata.ro.html": true,
	"/og.png":                  true,
}

// SecurityHeaders adds strict security headers to every response. The app owns
// these headers exclusively — the nginx vhost must NOT also emit them, or the
// browser sees duplicate/conflicting policies (it then enforces the most
// restrictive intersection, which is fragile and surprising).
//
// scriptHashes are CSP hash sources for the inline import maps that pin every
// module's hash (see appassets.ImportMapHashes); they are the only inline
// script the policy admits.
func SecurityHeaders(next http.Handler, scriptHashes ...string) http.Handler {
	scriptSrc := "script-src 'self'"
	for _, hash := range scriptHashes {
		scriptSrc += " " + hash
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("X-Permitted-Cross-Domain-Policies", "none")
		// Code and API responses must arrive byte-for-byte. Besides preventing
		// sensitive API caching, no-transform stops CDN bot products from
		// injecting JavaScript into HTML and invalidating the published hashes.
		h.Set("Cache-Control", "no-store, no-transform")
		// Deny every capability the app does not use. camera/microphone stay
		// self-enabled for calls and QR scanning; everything else is a sensor,
		// tracking surface, or device bridge this app has no business touching.
		//
		// Only feature names the browser actually recognises belong here: an
		// unknown one is ignored but logs a console error on every page load,
		// which buries real warnings. The browser smoke test fails the build on
		// exactly that error, so this list stays honest.
		h.Set("Permissions-Policy",
			"camera=(self), microphone=(self), fullscreen=(self), autoplay=(self), "+
				"display-capture=(self), geolocation=(), payment=(), usb=(), serial=(), "+
				"hid=(), midi=(), accelerometer=(), gyroscope=(), magnetometer=(), "+
				"idle-detection=(), local-fonts=(), compute-pressure=(), "+
				"screen-wake-lock=(self), "+
				"otp-credentials=(), "+
				"publickey-credentials-get=(), storage-access=()")
		// attribution-reporting, browsing-topics and interest-cohort are
		// deliberately absent: Chrome removed those APIs (FLoC first, then
		// Topics), and naming a feature the browser no longer knows makes it
		// reject the token and log an error on every page load. There is
		// nothing left for them to switch off.
		//
		// attribution-reporting likewise: Chrome dropped the API,
		// and naming a feature the browser no longer knows makes it reject the
		// token and log an error on every page load. Noise in the console is not
		// free — it is where a real violation goes unnoticed.
		// Privacy-first CSP: no external origins, no inline scripts OR styles. The
		// whole app is same-origin ES modules + stylesheets; dynamic styling goes
		// through the CSSOM (element.style.x = …), which CSP does not block.
		// blob:/data: cover file previews and the inline SVG favicon.
		h.Set("Content-Security-Policy",
			"default-src 'self'; "+
				"base-uri 'none'; "+
				"object-src 'none'; "+
				scriptSrc+"; "+
				"style-src 'self'; "+
				"img-src 'self' blob: data:; "+
				"media-src 'self' blob:; "+
				"font-src 'self'; "+
				"connect-src 'self'; "+
				"manifest-src 'self'; "+
				"worker-src 'self'; "+
				"child-src 'none'; "+
				"frame-src 'none'; "+
				// Inline event handlers and style="" attributes are not used
				// anywhere; refusing them removes the injection sinks that
				// script-src/style-src alone still permit.
				"script-src-attr 'none'; "+
				"style-src-attr 'none'; "+
				// Every render path builds DOM nodes and appends strings as text,
				// so no code needs the innerHTML sink. Declaring no policy makes
				// any future assignment to it a runtime error rather than a
				// silently reintroduced XSS sink.
				"require-trusted-types-for 'script'; "+
				"trusted-types 'none'; "+
				"form-action 'self'; "+
				"frame-ancestors 'none'")
		// HSTS — 2 years, preload-eligible.
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload")
		if !indexable[r.URL.Path] {
			h.Set("X-Robots-Tag", "noindex")
		}
		next.ServeHTTP(w, r)
	})
}
