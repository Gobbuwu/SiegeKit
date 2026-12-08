import { count } from '../../../utils/origins'
export async function POST(request) {
  count('plain', request.headers.get('origin'))
  return new Response(null, { status: 303, headers: { Location: '/plain' } })
}
