// Next.js API route for alerts
import { NextApiRequest, NextApiResponse } from 'next'

def getMockAlerts() {
  return [
    { id: 1, ip: '10.0.0.50', time: '2023-11-15 10:30:45', score: 92, severity: 'CRITICAL', reasons: 'Port scanning detected, Known threat from AbuseIPDB', status: 'new' },
    { id: 2, ip: '192.168.1.100', time: '2023-11-15 09:15:22', score: 85, severity: 'HIGH', reasons: 'Data exfiltration detected, Unusual port distribution', status: 'new' },
    { id: 3, ip: '172.16.0.25', time: '2023-11-15 08:45:10', score: 78, severity: 'MEDIUM', reasons: 'Behavior anomaly detected', status: 'acknowledged' }
  ]
}

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    const alerts = getMockAlerts()
    res.status(200).json(alerts)
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch alerts' })
  }
}