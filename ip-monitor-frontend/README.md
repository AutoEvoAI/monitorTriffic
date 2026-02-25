# IP Monitor Dashboard - Next.js Frontend

A modern dashboard for monitoring IP traffic and detecting suspicious activity.

## Features

- **Real-time Statistics**: View total connections, suspicious IPs, reverse traces, and alerts
- **Interactive Charts**: Visualize suspicious IPs by severity and detection trends
- **Traffic Analysis**: Top outbound traffic ranking with detailed breakdown
- **Suspicious IP List**: Filterable table showing detected suspicious IPs with severity levels
- **Alert Management**: Recent alerts with severity indicators and action buttons
- **Responsive Design**: Works on desktop and mobile devices

## Installation

```bash
# Install dependencies
npm install

# Run development server
npm run dev

# Build for production
npm run build
npm run start
```

## API Endpoints

The frontend expects the following API endpoints:

- `GET /api/stats` - System statistics
- `GET /api/suspicious-ips` - List of suspicious IPs
- `GET /api/traffic-stats` - Traffic statistics
- `GET /api/alerts` - Recent alerts

## Configuration

Edit the API endpoints in `pages/index.js` to point to your backend service.

## Technologies

- Next.js 13
- React 18
- Chart.js with react-chartjs-2
- Tailwind CSS
- Axios for API calls
- date-fns for date formatting

## Screenshots

![Dashboard Overview](https://via.placeholder.com/1200x600.png?text=IP+Monitor+Dashboard)

![Suspicious IPs Table](https://via.placeholder.com/1200x400.png?text=Suspicious+IP+Table)

![Traffic Statistics](https://via.placeholder.com/1200x400.png?text=Traffic+Statistics)

## Development

```bash
# Start development server
npm run dev

# Run linter
npm run lint
```

## Deployment

The application can be deployed to Vercel, Netlify, or any Node.js hosting platform.

## License

MIT