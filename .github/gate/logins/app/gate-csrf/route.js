import { all } from '../../utils/origins'
// The form runs by Origin, for the gate (ADR 0088).
export const dynamic = 'force-dynamic'
export async function GET() {
  return Response.json(all())
}
