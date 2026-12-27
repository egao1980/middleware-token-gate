# middleware-token-gate

`token-gate-handler`, a [middleware-protocol](https://github.com/egao1980/middleware-protocol) mixin that keeps a local web app to the person who started it. The run makes a random bootstrap token and opens a one-time URL; the gate swaps that token, once, for an HttpOnly, SameSite=Strict session cookie and redirects to the clean URL. Every other request needs the cookie, else 403, before anything inside runs.

**The gate alone does not stop same-site pages.** `SameSite=Strict` stops other sites. A page on another port of the same host (`http://localhost:3000`) or on a sibling subdomain is the same site: its POST carries the cookie and passes. Put [middleware-cross-origin](https://github.com/egao1980/middleware-cross-origin) behind the gate:

```lisp
(asdf:load-system "middleware-token-gate")
(asdf:load-system "middleware-cross-origin")

(stack-middleware-clack:clack-app
 (stack-middleware:make-handler '(stack-middleware-token-gate:token-gate-handler
                                  stack-middleware-cross-origin:cross-origin-handler
                                  stack-middleware-clack:clack-handler)
                                :app #'my-clack-app
                                :token-gate-token token))
```

- Options `:token-gate-token` (required; 32 to 512 characters of `[A-Za-z0-9_-]`, a string or an `http-protocol` secret) and `:token-gate-name` (cookie name and URL field, default `"token-gate"`).
- `:token-gate-lifetime` (0.2.0; seconds, default none): for a URL that others can read before the browser uses it, such as one in a program's arguments (the process list). The token is refused after that time. The token presented a second time without the session cookie ends the session: two parties held the URL. `token-gate-replayed` is called then, for example to close open streams.
- Two secrets: the bootstrap token travels in the URL and is good for one exchange; the cookie holds a separate 256-bit session secret from `secrets-protocol`, made when the handler is made. Values are compared in constant time. Concurrent exchanges: exactly one wins.
- The rules are the policy-protocol policy `token-gate-policy`; `token-gate-decision` returns its decision, which names the rule that let a request through or refused it (`exchange`, `session-cookie`, `bad-exchange`, `no-session`).
- `token-gate-forbidden` (the refusal) and `token-gate-answer` (the whole gate step) are generic functions: a subclass gives its own 403 page, or wraps the step so a condition becomes an error response.
- Clack requests only ([middleware-backend-clack](https://github.com/egao1980/middleware-backend-clack)). Any other request class signals an error; the gate never passes it through.
- Package `middleware-token-gate`, nickname `stack-middleware-token-gate`. The file header of `src/gate.lisp` is the specification. Moved out of [rpc-backend-htmx](https://github.com/egao1980/rpc-backend-htmx) 0.6.1 (rpc-backend-htmx#20), which now uses it. Brief: [cl-stack middleware.md](https://github.com/egao1980/cl-stack/blob/main/docs/capabilities/middleware.md).

```lisp
(asdf:load-system "middleware-token-gate")
(asdf:load-system "crypto-backend-ironclad")   ; a secrets-protocol backend

(let ((token (secrets-protocol:token-urlsafe 32)))
  (format t "Open ~A~%" (stack-middleware-token-gate:token-gate-url
                          "http://127.0.0.1:8080/" token))
  (stack-middleware-clack:clack-app
   (stack-middleware:make-handler '(stack-middleware-token-gate:token-gate-handler
                                    stack-middleware-clack:clack-handler)
                                  :app #'my-clack-app
                                  :token-gate-token token)))
```

```sh
cl-repo test --system middleware-token-gate
```

## Changes

- 0.2.1: tokens go to `secrets-protocol:constant-time-equal` as strings (#5). No API change.
- 0.2.0: `:token-gate-lifetime`, `token-gate-replayed`. Without a lifetime nothing changes.
- 0.1.0: first release, the gate of rpc-backend-htmx 0.6.1 as a mixin, same rules.

## License

MIT, see [LICENSE](LICENSE).
