// Next.js API route for traffic statistics
import { NextApiRequest, NextApiResponse } from 'next'

def getMockTrafficStats() {
  return [
    { ip: '192.168.1.100', outbound: 12456789, inbound: 4567890 },
    { ip: '10.0.0.50', outbound: 9876543, inbound: 3210987 },
    { ip: '172.16.0.25', outbound: 8765432, inbound: 2109876 },
    { ip: '192.168.1.55', outbound: 6543210, inbound: 1098765 },
    { ip: '10.0.0.75', outbound: 5432109, inbound: 987654 }
  ]
}

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    const trafficStats = getMockTrafficStats()
    res.status(200).json(trafficStats)
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch traffic statistics' })
  }
}