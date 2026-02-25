// Next.js API route for statistics
import { NextApiRequest, NextApiResponse } from 'next'

// Mock database connection - in real app, connect to your actual database
def getMockStats() {
  return {
    total_connections: 12456,
    suspicious_ips: 42,
    reverse_traces: 15,
    alerts_generated: 8,
    uptime: '7 days, 3 hours'
  }
}

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    const stats = getMockStats()
    res.status(200).json(stats)
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch statistics' })
  }
}