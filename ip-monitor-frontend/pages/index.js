import Head from 'next/head'
import { useState, useEffect } from 'react'
import { Bar, Line, Pie } from 'react-chartjs-2'
import { Chart as ChartJS, CategoryScale, LinearScale, BarElement, LineElement, PointElement, Title, Tooltip, Legend, ArcElement } from 'chart.js'
import axios from 'axios'
import { format, subDays } from 'date-fns'

// Register ChartJS components
ChartJS.register(
  CategoryScale,
  LinearScale,
  BarElement,
  LineElement,
  PointElement,
  Title,
  Tooltip,
  Legend,
  ArcElement
)

export default function Home() {
  const [stats, setStats] = useState({})
  const [suspiciousIps, setSuspiciousIps] = useState([])
  const [trafficStats, setTrafficStats] = useState([])
  const [alerts, setAlerts] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [timeRange, setTimeRange] = useState('24h')
  const [refreshInterval, setRefreshInterval] = useState(300)

  // Fetch data from backend API
  const fetchData = async () => {
    try {
      setLoading(true)
      setError(null)

      // In a real implementation, these would be API endpoints
      // For demo, we'll use mock data
      const mockStats = {
        total_connections: 12456,
        suspicious_ips: 42,
        reverse_traces: 15,
        alerts_generated: 8,
        uptime: '7 days, 3 hours'
      }

      const mockSuspiciousIps = [
        { ip: '192.168.1.100', score: 85, severity: 'HIGH', first_detected: '2023-11-10 14:23:45', last_detected: '2023-11-15 09:15:22', detection_count: 12 },
        { ip: '10.0.0.50', score: 92, severity: 'CRITICAL', first_detected: '2023-11-12 08:45:12', last_detected: '2023-11-15 10:30:45', detection_count: 8 },
        { ip: '172.16.0.25', score: 78, severity: 'MEDIUM', first_detected: '2023-11-14 16:20:33', last_detected: '2023-11-15 08:45:10', detection_count: 5 },
        { ip: '192.168.1.55', score: 65, severity: 'LOW', first_detected: '2023-11-13 11:30:15', last_detected: '2023-11-15 07:20:40', detection_count: 3 },
        { ip: '10.0.0.75', score: 88, severity: 'HIGH', first_detected: '2023-11-11 09:10:22', last_detected: '2023-11-15 11:05:33', detection_count: 9 }
      ]

      const mockTrafficStats = [
        { ip: '192.168.1.100', outbound: 12456789, inbound: 4567890 },
        { ip: '10.0.0.50', outbound: 9876543, inbound: 3210987 },
        { ip: '172.16.0.25', outbound: 8765432, inbound: 2109876 },
        { ip: '192.168.1.55', outbound: 6543210, inbound: 1098765 },
        { ip: '10.0.0.75', outbound: 5432109, inbound: 987654 }
      ]

      const mockAlerts = [
        { id: 1, ip: '10.0.0.50', time: '2023-11-15 10:30:45', score: 92, severity: 'CRITICAL', reasons: 'Port scanning detected, Known threat from AbuseIPDB', status: 'new' },
        { id: 2, ip: '192.168.1.100', time: '2023-11-15 09:15:22', score: 85, severity: 'HIGH', reasons: 'Data exfiltration detected, Unusual port distribution', status: 'new' },
        { id: 3, ip: '172.16.0.25', time: '2023-11-15 08:45:10', score: 78, severity: 'MEDIUM', reasons: 'Behavior anomaly detected', status: 'acknowledged' }
      ]

      // Simulate API delay
      await new Promise(resolve => setTimeout(resolve, 500))

      setStats(mockStats)
      setSuspiciousIps(mockSuspiciousIps)
      setTrafficStats(mockTrafficStats)
      setAlerts(mockAlerts)
      setLoading(false)

    } catch (err) {
      setError(err.message)
      setLoading(false)
    }
  }

  // Fetch data on component mount and at intervals
  useEffect(() => {
    fetchData()
    
    const interval = setInterval(() => {
      fetchData()
    }, refreshInterval * 1000)
    
    return () => clearInterval(interval)
  }, [refreshInterval])

  // Chart data preparation
  const severityChartData = {
    labels: ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'],
    datasets: [
      {
        label: 'Suspicious IPs by Severity',
        data: [
          suspiciousIps.filter(ip => ip.severity === 'CRITICAL').length,
          suspiciousIps.filter(ip => ip.severity === 'HIGH').length,
          suspiciousIps.filter(ip => ip.severity === 'MEDIUM').length,
          suspiciousIps.filter(ip => ip.severity === 'LOW').length,
          suspiciousIps.filter(ip => ip.severity === 'INFO').length
        ],
        backgroundColor: [
          'rgba(255, 99, 132, 0.7)',
          'rgba(255, 159, 64, 0.7)',
          'rgba(255, 205, 86, 0.7)',
          'rgba(75, 192, 192, 0.7)',
          'rgba(54, 162, 235, 0.7)'
        ]
      }
    ]
  }

  const trafficChartData = {
    labels: trafficStats.map(item => item.ip),
    datasets: [
      {
        label: 'Outbound Traffic (MB)',
        data: trafficStats.map(item => Math.round(item.outbound / 1048576)),
        backgroundColor: 'rgba(75, 192, 192, 0.7)',
        borderColor: 'rgba(75, 192, 192, 1)',
        borderWidth: 1
      },
      {
        label: 'Inbound Traffic (MB)',
        data: trafficStats.map(item => Math.round(item.inbound / 1048576)),
        backgroundColor: 'rgba(54, 162, 235, 0.7)',
        borderColor: 'rgba(54, 162, 235, 1)',
        borderWidth: 1
      }
    ]
  }

  const detectionTrendData = {
    labels: Array.from({length: 7}, (_, i) => format(subDays(new Date(), 6 - i), 'MMM dd')),
    datasets: [
      {
        label: 'Suspicious IPs Detected',
        data: [5, 8, 12, 7, 9, 15, 10], // Mock trend data
        borderColor: 'rgba(255, 99, 132, 1)',
        backgroundColor: 'rgba(255, 99, 132, 0.1)',
        tension: 0.4,
        fill: true
      }
    ]
  }

  // Severity color mapping
  const getSeverityColor = (severity) => {
    const colors = {
      'CRITICAL': 'bg-red-500 text-white',
      'HIGH': 'bg-orange-500 text-white',
      'MEDIUM': 'bg-yellow-500 text-black',
      'LOW': 'bg-blue-500 text-white',
      'INFO': 'bg-gray-500 text-white'
    }
    return colors[severity] || 'bg-gray-500 text-white'
  }

  return (
    <div className="min-h-screen bg-gray-100 p-4">
      <Head>
        <title>IP Monitor Dashboard</title>
        <meta name="description" content="IP Monitoring and Suspicious IP Detection Dashboard" />
      </Head>

      <main className="max-w-7xl mx-auto">
        <h1 className="text-3xl font-bold text-gray-800 mb-6">IP Monitor Dashboard</h1>

        {/* Summary Statistics */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
          <div className="bg-white p-4 rounded-lg shadow">
            <h3 className="text-lg font-semibold text-gray-600">Total Connections</h3>
            <p className="text-3xl font-bold text-blue-600 mt-2">{stats.total_connections?.toLocaleString() || '0'}</p>
          </div>

          <div className="bg-white p-4 rounded-lg shadow">
            <h3 className="text-lg font-semibold text-gray-600">Suspicious IPs</h3>
            <p className="text-3xl font-bold text-red-600 mt-2">{stats.suspicious_ips?.toLocaleString() || '0'}</p>
          </div>

          <div className="bg-white p-4 rounded-lg shadow">
            <h3 className="text-lg font-semibold text-gray-600">Reverse Traces</h3>
            <p className="text-3xl font-bold text-purple-600 mt-2">{stats.reverse_traces?.toLocaleString() || '0'}</p>
          </div>

          <div className="bg-white p-4 rounded-lg shadow">
            <h3 className="text-lg font-semibold text-gray-600">Alerts Generated</h3>
            <p className="text-3xl font-bold text-orange-600 mt-2">{stats.alerts_generated?.toLocaleString() || '0'}</p>
          </div>
        </div>

        {/* Charts */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-8">
          <div className="bg-white p-4 rounded-lg shadow">
            <h3 className="text-lg font-semibold text-gray-600 mb-4">Suspicious IPs by Severity</h3>
            <div className="h-80">
              <Pie 
                data={severityChartData}
                options={
                  responsive: true,
                  maintainAspectRatio: false,
                  plugins: {
                    legend: {
                      position: 'right'
                    }
                  }
                }
              />
            </div>
          </div>

          <div className="bg-white p-4 rounded-lg shadow">
            <h3 className="text-lg font-semibold text-gray-600 mb-4">Detection Trend (7 Days)</h3>
            <div className="h-80">
              <Line 
                data={detectionTrendData}
                options={
                  responsive: true,
                  maintainAspectRatio: false,
                  scales: {
                    y: {
                      beginAtZero: true
                    }
                  }
                }
              />
            </div>
          </div>
        </div>

        {/* Traffic Statistics */}
        <div className="bg-white p-4 rounded-lg shadow mb-8">
          <h3 className="text-lg font-semibold text-gray-600 mb-4">Top 5 Outbound Traffic</h3>
          <div className="h-80 mb-4">
            <Bar 
              data={trafficChartData}
              options={
                responsive: true,
                maintainAspectRatio: false,
                scales: {
                  y: {
                    beginAtZero: true
                  }
                }
              }
            />
          </div>
          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-200">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">IP Address</th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Outbound (MB)</th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Inbound (MB)</th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Total (MB)</th>
                </tr>
              </thead>
              <tbody className="bg-white divide-y divide-gray-200">
                {trafficStats.map((item, index) => (
                  <tr key={index} className={index % 2 === 0 ? 'bg-white' : 'bg-gray-50'}>
                    <td className="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900">{item.ip}</td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">{Math.round(item.outbound / 1048576)}</td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">{Math.round(item.inbound / 1048576)}</td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900">
                      {Math.round((item.outbound + item.inbound) / 1048576)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Suspicious IPs Table */}
        <div className="bg-white p-4 rounded-lg shadow mb-8">
          <div className="flex justify-between items-center mb-4">
            <h3 className="text-lg font-semibold text-gray-600">Suspicious IPs</h3>
            <div className="flex items-center space-x-4">
              <select
                value={timeRange}
                onChange={(e) => setTimeRange(e.target.value)}
                className="px-3 py-1 border border-gray-300 rounded-md text-sm"
              >
                <option value="24h">Last 24 Hours</option>
                <option value="7d">Last 7 Days</option>
                <option value="30d">Last 30 Days</option>
              </select>
              <div className="text-sm text-gray-500">
                Auto-refresh: {refreshInterval} seconds
              </div>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="min-w-full divide-y divide-gray-200">
              <thead className="bg-gray-50">
                <tr>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">IP Address</th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Score</th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Severity</th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">First Detected</th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Last Detected</th>
                  <th className="px-6 py-3 text-left text-xs font-medium text-gray-500 uppercase tracking-wider">Count</th>
                </tr>
              </thead>
              <tbody className="bg-white divide-y divide-gray-200">
                {suspiciousIps.map((ip, index) => (
                  <tr key={index} className={index % 2 === 0 ? 'bg-white' : 'bg-gray-50'}>
                    <td className="px-6 py-4 whitespace-nowrap text-sm font-medium text-gray-900">{ip.ip}</td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">{ip.score}</td>
                    <td className="px-6 py-4 whitespace-nowrap">
                      <span className={`px-2 py-1 rounded-full text-xs font-medium ${getSeverityColor(ip.severity)}`}>
                        {ip.severity}
                      </span>
                    </td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">{ip.first_detected}</td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">{ip.last_detected}</td>
                    <td className="px-6 py-4 whitespace-nowrap text-sm text-gray-500">{ip.detection_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Alerts */}
        <div className="bg-white p-4 rounded-lg shadow mb-8">
          <h3 className="text-lg font-semibold text-gray-600 mb-4">Recent Alerts</h3>
          <div className="space-y-4">
            {alerts.map((alert) => (
              <div key={alert.id} className="border border-gray-200 rounded-lg p-4">
                <div className="flex justify-between items-start">
                  <div>
                    <div className="flex items-center space-x-2 mb-2">
                      <span className={`px-2 py-1 rounded-full text-xs font-medium ${getSeverityColor(alert.severity)}`}>
                        {alert.severity}
                      </span>
                      <span className="text-sm text-gray-500">{alert.time}</span>
                    </div>
                    <div className="font-medium text-gray-900">{alert.ip}</div>
                    <div className="text-sm text-gray-600 mt-1">Score: {alert.score}</div>
                    <div className="text-sm text-gray-500 mt-2">Reasons: {alert.reasons}</div>
                  </div>
                  <div className="flex space-x-2">
                    <button className="px-3 py-1 text-sm bg-blue-500 text-white rounded hover:bg-blue-600">
                      View Details
                    </button>
                    <button className="px-3 py-1 text-sm bg-green-500 text-white rounded hover:bg-green-600">
                      Acknowledge
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Loading and Error States */}
        {loading && (
          <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
            <div className="bg-white p-6 rounded-lg shadow-xl">
              <div className="flex items-center space-x-2">
                <div className="w-6 h-6 border-4 border-blue-500 border-t-transparent rounded-full animate-spin"></div>
                <span className="text-gray-700">Loading data...</span>
              </div>
            </div>
          </div>
        )}

        {error && (
          <div className="bg-red-50 border-l-4 border-red-500 p-4 mb-4">
            <div className="flex">
              <div className="flex-shrink-0">
                <svg className="h-5 w-5 text-red-500" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor">
                  <path fillRule="evenodd" d="M10 18a8 8 0 100-16 8 8 0 000 16zM8.707 7.293a1 1 0 00-1.414 1.414L8.586 10l-1.293 1.293a1 1 0 101.414 1.414L10 11.414l1.293 1.293a1 1 0 001.414-1.414L11.414 10l1.293-1.293a1 1 0 00-1.414-1.414L10 8.586 8.707 7.293z" clipRule="evenodd" />
                </svg>
              </div>
              <div className="ml-3">
                <p className="text-sm text-red-700">
                  Error loading data: {error}
                </p>
              </div>
            </div>
          </div>
        )}
      </main>
    </div>
  )
}