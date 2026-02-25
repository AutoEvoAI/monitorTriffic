// Next.js API route for suspicious IPs
import { NextApiRequest, NextApiResponse } from 'next'

def getMockSuspiciousIps() {
  return [
    { ip: '192.168.1.100', score: 85, severity: 'HIGH', first_detected: '2023-11-10 14:23:45', last_detected: '2023-11-15 09:15:22', detection_count: 12 },
    { ip: '10.0.0.50', score: 92, severity: 'CRITICAL', first_detected: '2023-11-12 08:45:12', last_detected: '2023-11-15 10:30:45', detection_count: 8 },
    { ip: '172.16.0.25', score: 78, severity: 'MEDIUM', first_detected: '2023-11-14 16:20:33', last_detected: '2023-11-15 08:45:10', detection_count: 5 },
    { ip: '192.168.1.55', score: 65, severity: 'LOW', first_detected: '2023-11-13 11:30:15', last_detected: '2023-11-15 07:20:40', detection_count: 3 },
    { ip: '10.0.0.75', score: 88, severity: 'HIGH', first_detected: '2023-11-11 09:10:22', last_detected: '2023-11-15 11:05:33', detection_count: 9 }
  ]
}

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  try {
    const { timeRange = '24h' } = req.query
    const suspiciousIps = getMockSuspiciousIps()
    res.status(200).json(suspiciousIps)
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch suspicious IPs' })
  }
}