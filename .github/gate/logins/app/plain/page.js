import Hello from './hello'
// A plain HTML form with no anti-CSRF token whose route handler checks
// nothing (ADR 0088): ZAP's 10202 here is a real weakness.
export default function Plain() {
  return (<main><Hello /><form method="post" action="/plain/submit">
    <input name="text" /><button>Send</button>
  </form></main>)
}
