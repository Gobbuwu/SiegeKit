import { NextResponse } from 'next/server'

// A session here is any Supabase auth cookie.
const signedIn = (request) => request.cookies.getAll().some((c) => /^sb-.*-auth-token/.test(c.name))

// The login page, keeping where the visitor was going.
function toLogin(request) {
  const login = new URL('/login', request.url)
  login.searchParams.set('next', request.nextUrl.pathname + request.nextUrl.search)
  return NextResponse.redirect(login)
}

export function proxy(request) {
  const path = request.nextUrl.pathname
  // Issue #94 (ADR 0073): workspace pages behind a login wall, as Porchlet's
  // proxy sends a request with no session to /login?next=... with a 307
  // before any page or Server Action runs. The gate's scans of /w send none.
  if (path === '/w' || path.startsWith('/w/')) return signedIn(request) ? NextResponse.next() : toLogin(request)
  // The write-replay gate's pages (issues #95 and #96, ADR 0074) as
  // Porchlet serves them: a Content-Security-Policy with a fresh nonce on
  // every answer, and a visitor with no session sent to the login page.
  const nonce = Buffer.from(crypto.randomUUID()).toString('base64')
  const csp = `default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'; style-src 'self' 'nonce-${nonce}'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'`
  let response
  if ((path === '/ws' || path.startsWith('/ws/') || path === '/latest') && !signedIn(request)) {
    response = toLogin(request)
  } else {
    const h = new Headers(request.headers)
    h.set('x-nonce', nonce)
    h.set('content-security-policy', csp)
    response = NextResponse.next({ request: { headers: h } })
  }
  response.headers.set('content-security-policy', csp)
  return response
}

export const config = { matcher: ['/w/:path*', '/ws', '/ws/:path*', '/p/:path*', '/latest'] }
