import { useState, useEffect, useCallback, useRef } from 'react';

interface AppSettings {
  darkMode: boolean;
  soundAlerts: boolean;
  desktopNotifications: boolean;
  alertThreshold: number;
  updateInterval: number;
  networkInterface: string;
  maxAlerts: number;
}
const DEFAULT_SETTINGS: AppSettings = {
  darkMode: true, soundAlerts: false, desktopNotifications: false,
  alertThreshold: 0.7, updateInterval: 1.0, networkInterface: 'Ethernet', maxAlerts: 5,
};
function loadSettings(): AppSettings {
  try { const s = localStorage.getItem('netguard_settings'); if (s) return {...DEFAULT_SETTINGS, ...JSON.parse(s)}; } catch {}
  return DEFAULT_SETTINGS;
}
function playAlertSound() {
  try {
    const ctx = new (window.AudioContext || (window as any).webkitAudioContext)();
    const o = ctx.createOscillator(); const g = ctx.createGain();
    o.connect(g); g.connect(ctx.destination);
    o.frequency.setValueAtTime(880, ctx.currentTime);
    o.frequency.setValueAtTime(440, ctx.currentTime + 0.1);
    g.gain.setValueAtTime(0.3, ctx.currentTime);
    g.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.3);
    o.start(ctx.currentTime); o.stop(ctx.currentTime + 0.3);
  } catch {}
}
import { motion, AnimatePresence } from 'framer-motion';
import { 
  Shield, 
  Activity, 
  Globe, 
  AlertTriangle, 
  CheckCircle, 
  Clock,
  Server,
  Cpu,
  Wifi,
  Lock,
  Zap,
  TrendingUp,
  TrendingDown,
  MapPin,
  Search,
  Filter,
  Bell,
  Settings
} from 'lucide-react';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { ScrollArea } from '@/components/ui/scroll-area';
import { Input } from '@/components/ui/input';
import { 
  AreaChart, 
  Area, 
  XAxis, 
  YAxis, 
  CartesianGrid, 
  Tooltip, 
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar
} from 'recharts';

// Types
interface Threat {
  id: string;
  timestamp: string;
  type: 'DDoS' | 'Port Scan' | 'Brute Force' | 'MITM' | 'Normal';
  severity: 'low' | 'medium' | 'high' | 'critical';
  sourceIP: string;
  destinationIP: string;
  country: string;
  confidence: number;
  lat?: number;
  lng?: number;
}

interface TrafficData {
  time: string;
  packets: number;
  threats: number;
  bandwidth: number;
}

interface Alert {
  id: string;
  message: string;
  type: 'success' | 'warning' | 'error';
  timestamp: string;
}

// Mock Data Generators
const generateThreat = (id: number): Threat => {
  const types: Threat['type'][] = ['DDoS', 'Port Scan', 'Brute Force', 'MITM', 'Normal'];
  const severities: Threat['severity'][] = ['low', 'medium', 'high', 'critical'];
  const countries = [
    { name: 'China', lat: 35.8617, lng: 104.1954 },
    { name: 'Russia', lat: 61.5240, lng: 105.3188 },
    { name: 'USA', lat: 37.0902, lng: -95.7129 },
    { name: 'Brazil', lat: -14.2350, lng: -51.9253 },
    { name: 'India', lat: 20.5937, lng: 78.9629 },
    { name: 'Germany', lat: 51.1657, lng: 10.4515 },
    { name: 'UK', lat: 55.3781, lng: -3.4360 },
    { name: 'North Korea', lat: 40.3399, lng: 127.5101 },
  ];
  
  const country = countries[Math.floor(Math.random() * countries.length)];
  const type = types[Math.floor(Math.random() * types.length)];
  
  return {
    id: `THREAT-${Date.now()}-${id}`,
    timestamp: new Date().toISOString(),
    type,
    severity: type === 'Normal' ? 'low' : severities[Math.floor(Math.random() * severities.length)],
    sourceIP: `${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`,
    destinationIP: `192.168.${Math.floor(Math.random() * 256)}.${Math.floor(Math.random() * 256)}`,
    country: country.name,
    confidence: Math.floor(Math.random() * 30) + 70,
    lat: country.lat + (Math.random() - 0.5) * 10,
    lng: country.lng + (Math.random() - 0.5) * 10,
  };
};

const generateTrafficData = (points: number = 20): TrafficData[] => {
  return Array.from({ length: points }, (_, i) => ({
    time: new Date(Date.now() - (points - i) * 1000).toLocaleTimeString('en-US', { 
      hour12: false, 
      hour: '2-digit', 
      minute: '2-digit', 
      second: '2-digit' 
    }),
    packets: Math.floor(Math.random() * 5000) + 1000,
    threats: Math.floor(Math.random() * 50),
    bandwidth: Math.floor(Math.random() * 100) + 20,
  }));
};

// Protocol Distribution Data
const protocolData = [
  { name: 'TCP', value: 65, color: '#00ff88' },
  { name: 'UDP', value: 25, color: '#00d4ff' },
  { name: 'ICMP', value: 7, color: '#ffa502' },
  { name: 'Other', value: 3, color: '#8b5cf6' },
];

// Attack Type Distribution
const attackTypeData = [
  { name: 'DDoS', count: 45, color: '#ff4757' },
  { name: 'Port Scan', count: 32, color: '#ffa502' },
  { name: 'Brute Force', count: 18, color: '#ff6b81' },
  { name: 'MITM', count: 8, color: '#8b5cf6' },
];

// Notification Panel Component
const NotificationPanel = ({ onClose, alerts }: { onClose: () => void; alerts: Alert[] }) => (
  <div style={{position:'fixed', top:'70px', right:'80px', width:'360px', zIndex:9999, backgroundColor:'#0d1117', border:'1px solid #374151', borderRadius:'12px', boxShadow:'0 25px 50px rgba(0,0,0,0.8)'}}>
    <div style={{display:'flex', alignItems:'center', justifyContent:'space-between', padding:'12px 16px', borderBottom:'1px solid #374151'}}>
      <h3 style={{color:'white', fontWeight:600, fontSize:'14px', margin:0}}>Notifications</h3>
      <div style={{display:'flex', alignItems:'center', gap:'8px'}}>
        <span style={{color:'#00ff88', fontSize:'12px'}}>{alerts.length} new</span>
        <button onClick={onClose} style={{color:'#9ca3af', background:'none', border:'none', cursor:'pointer', fontSize:'18px', lineHeight:1, padding:'0 4px'}}>✕</button>
      </div>
    </div>
    <div style={{maxHeight:'320px', overflowY:'auto'}}>
      {alerts.length === 0 ? (
        <div style={{padding:'32px 16px', textAlign:'center', color:'#6b7280', fontSize:'14px'}}>No notifications</div>
      ) : (
        alerts.slice(0, 10).map((alert, i) => (
          <div key={i} style={{padding:'12px 16px', borderBottom:'1px solid #1f2937', cursor:'pointer'}}>
            <div style={{display:'flex', alignItems:'flex-start', gap:'10px'}}>
              <div style={{marginTop:'4px', width:'8px', height:'8px', borderRadius:'50%', flexShrink:0, backgroundColor:
                alert.type === 'error' ? '#ef4444' :
                alert.type === 'warning' ? '#f59e0b' : '#00ff88'
              }} />
              <div>
                <p style={{color:'white', fontSize:'12px', fontWeight:500, margin:'0 0 4px 0'}}>{alert.message}</p>
                <p style={{color:'#6b7280', fontSize:'11px', margin:0}}>{alert.timestamp}</p>
              </div>
            </div>
          </div>
        ))
      )}
    </div>
    <div style={{padding:'10px 16px', borderTop:'1px solid #374151', textAlign:'center'}}>
      <button onClick={onClose} style={{color:'#00ff88', fontSize:'12px', background:'none', border:'none', cursor:'pointer', textDecoration:'underline'}}>Mark all as read</button>
    </div>
  </div>
);

// Settings Panel Component
const SettingsPanel = ({ onClose, settings, onSave }: { 
  onClose: () => void; 
  settings: AppSettings;
  onSave: (s: AppSettings) => void;
}) => {
  const [local, setLocal] = useState<AppSettings>({...settings});

  const handleSave = () => {
    onSave(local);
    localStorage.setItem('netguard_settings', JSON.stringify(local));
    onClose();
  };

  const row = {display:'flex', alignItems:'center', justifyContent:'space-between'} as React.CSSProperties;
  const label = {color:'white', fontSize:'14px'} as React.CSSProperties;
  const section = {color:'#6b7280', fontSize:'11px', fontWeight:600, textTransform:'uppercase' as const, letterSpacing:'0.05em', marginBottom:'10px'};
  const toggle = (on: boolean, key: keyof AppSettings) => (
    <div onClick={() => setLocal(p => ({...p, [key]: !p[key]}))}
      style={{width:'44px', height:'24px', borderRadius:'12px', backgroundColor: on ? '#00ff88' : '#4b5563', position:'relative', cursor:'pointer', transition:'background 0.2s', flexShrink:0}}>
      <div style={{position:'absolute', top:'3px', width:'18px', height:'18px', borderRadius:'50%', backgroundColor:'white', transition:'all 0.2s', left: on ? '23px' : '3px'}} />
    </div>
  );

  return (
    <div style={{position:'fixed', top:'70px', right:'16px', width:'310px', zIndex:9999, backgroundColor:'#0d1117', border:'1px solid #374151', borderRadius:'12px', boxShadow:'0 25px 50px rgba(0,0,0,0.9)'}}>
      <div style={{display:'flex', alignItems:'center', justifyContent:'space-between', padding:'14px 16px', borderBottom:'1px solid #374151'}}>
        <h3 style={{color:'white', fontWeight:700, fontSize:'15px', margin:0}}>Settings</h3>
        <button onClick={onClose} style={{color:'#9ca3af', background:'none', border:'none', cursor:'pointer', fontSize:'20px', lineHeight:1}}>✕</button>
      </div>

      <div style={{padding:'16px', display:'flex', flexDirection:'column', gap:'18px', maxHeight:'70vh', overflowY:'auto'}}>

        {/* Appearance */}
        <div>
          <p style={section}>Appearance</p>
          <div style={row}>
            <span style={label}>Dark Mode</span>
            {toggle(local.darkMode, 'darkMode')}
          </div>
        </div>

        {/* Alerts */}
        <div>
          <p style={section}>Alerts</p>
          <div style={{display:'flex', flexDirection:'column', gap:'10px'}}>
            <div style={row}>
              <span style={label}>Sound Alerts</span>
              {toggle(local.soundAlerts, 'soundAlerts')}
            </div>
          </div>
        </div>

        {/* Detection */}
        <div>
          <p style={section}>Detection</p>
          <div style={{marginBottom:'12px'}}>
            <div style={{...row, marginBottom:'6px'}}>
              <span style={label}>Alert Threshold</span>
              <span style={{color:'#00ff88', fontSize:'14px', fontWeight:600}}>{local.alertThreshold}</span>
            </div>
            <input type="range" min="0.1" max="1.0" step="0.1"
              value={local.alertThreshold}
              onChange={e => setLocal(p => ({...p, alertThreshold: parseFloat(e.target.value)}))}
              style={{width:'100%', accentColor:'#00ff88'}} />
            <div style={{display:'flex', justifyContent:'space-between'}}>
              <span style={{color:'#6b7280', fontSize:'11px'}}>Sensitive (0.1)</span>
              <span style={{color:'#6b7280', fontSize:'11px'}}>Strict (1.0)</span>
            </div>
          </div>
        </div>

        {/* Performance */}
        <div>
          <p style={section}>Performance</p>
          <div style={{...row, marginBottom:'6px'}}>
            <span style={label}>Update Interval</span>
            <span style={{color:'#00ff88', fontSize:'14px', fontWeight:600}}>{local.updateInterval}s</span>
          </div>
          <input type="range" min="0.5" max="5.0" step="0.5"
            value={local.updateInterval}
            onChange={e => setLocal(p => ({...p, updateInterval: parseFloat(e.target.value)}))}
            style={{width:'100%', accentColor:'#00ff88'}} />
          <div style={{display:'flex', justifyContent:'space-between'}}>
            <span style={{color:'#6b7280', fontSize:'11px'}}>Faster (0.5s)</span>
            <span style={{color:'#6b7280', fontSize:'11px'}}>Slower (5.0s)</span>
          </div>
        </div>

        {/* Network */}
        <div>
          <p style={section}>Network Interface</p>
          <select
            value={local.networkInterface}
            onChange={e => setLocal(p => ({...p, networkInterface: e.target.value}))}
            style={{width:'100%', backgroundColor:'#1f2937', color:'white', fontSize:'14px', borderRadius:'8px', padding:'8px 12px', border:'1px solid #4b5563', cursor:'pointer'}}>
            <option value="Ethernet">Ethernet</option>
            <option value="Wi-Fi">Wi-Fi</option>
            <option value="All">All Interfaces</option>
          </select>
        </div>

        {/* Max Alerts */}
        <div>
          <p style={section}>Display</p>
          <div style={{...row, marginBottom:'6px'}}>
            <span style={label}>Max Alerts Shown</span>
            <span style={{color:'#00ff88', fontSize:'14px', fontWeight:600}}>{local.maxAlerts}</span>
          </div>
          <input type="range" min="3" max="20" step="1"
            value={local.maxAlerts}
            onChange={e => setLocal(p => ({...p, maxAlerts: parseInt(e.target.value)}))}
            style={{width:'100%', accentColor:'#00ff88'}} />
        </div>
      </div>

      <div style={{padding:'12px 16px', borderTop:'1px solid #374151', display:'flex', gap:'8px'}}>
        <button onClick={onClose}
          style={{flex:1, backgroundColor:'#1f2937', color:'#9ca3af', fontSize:'14px', fontWeight:600, padding:'9px', borderRadius:'8px', border:'1px solid #374151', cursor:'pointer'}}>
          Cancel
        </button>
        <button onClick={handleSave}
          style={{flex:2, backgroundColor:'#00ff88', color:'black', fontSize:'14px', fontWeight:700, padding:'9px', borderRadius:'8px', border:'none', cursor:'pointer'}}>
          Save Settings
        </button>
      </div>
    </div>
  );
};

// Components
const Header = ({ isLive, toggleLive, alerts, settings, onSaveSettings }: { 
  isLive: boolean; toggleLive: () => void; alerts: Alert[];
  settings: AppSettings; onSaveSettings: (s: AppSettings) => void;
}) => {
  const [showNotifications, setShowNotifications] = useState(false);
  const [showSettings, setShowSettings] = useState(false);

  return (
  <header style={{
    backgroundColor: 'rgba(13,17,23,0.95)',
    backdropFilter: 'blur(12px)',
    position: 'sticky', top: 0, zIndex: 50, padding: '16px 24px',
    borderBottom: '1px solid #1f2937'
  }}>
    <div className="flex items-center justify-between">
      <div className="flex items-center gap-4">
        <div className="relative">
          <Shield className="w-10 h-10 text-[#00ff88]" />
          <div className="absolute -top-1 -right-1 w-3 h-3 bg-[#00ff88] rounded-full animate-pulse" />
        </div>
        <div>
          <h1 className="text-2xl font-bold text-white tracking-tight">
            NetGuard <span className="text-[#00ff88]">AI</span>
          </h1>
          <p className="text-xs text-gray-400">Real-Time Network Intrusion Detection</p>
        </div>
      </div>
      
      <div className="flex items-center gap-6">
        {/* System Status */}
        <div className="flex items-center gap-4 text-sm">

          {/* System Online */}
          <div className="flex items-center gap-2 cursor-default" style={{
            padding:'4px 8px', borderRadius:'6px', transition:'background 0.2s'
          }}
            onMouseEnter={e => (e.currentTarget.style.backgroundColor = 'rgba(0,255,136,0.08)')}
            onMouseLeave={e => (e.currentTarget.style.backgroundColor = 'transparent')}
          >
            <span className="status-dot status-online" />
            <span className="text-gray-300">System Online</span>
          </div>

          {/* Server Active */}
          <div style={{position:'relative', display:'inline-flex'}} className="group">
            <div className="flex items-center gap-2 cursor-default">
              <Server className="w-4 h-4 text-[#00d4ff]" />
              <span className="text-gray-300">Server: Active</span>
            </div>
            <div style={{
              position:'absolute', bottom:'-72px', left:'50%', transform:'translateX(-50%)',
              backgroundColor:'#1a1f2e', border:'1px solid #374151', borderRadius:'8px',
              padding:'8px 12px', width:'190px', zIndex:9999, pointerEvents:'none',
              opacity:0, transition:'opacity 0.2s'
            }} className="group-hover:opacity-100!">
              <p style={{color:'#00d4ff', fontSize:'11px', fontWeight:700, margin:'0 0 2px 0'}}>🖥️ Flask Backend</p>
              <p style={{color:'#9ca3af', fontSize:'11px', margin:0}}>REST API + WebSocket server running on port 5000.</p>
            </div>
          </div>

          {/* Network Connected */}
          <div style={{position:'relative', display:'inline-flex'}} className="group">
            <div className="flex items-center gap-2 cursor-default">
              <Wifi className="w-4 h-4 text-[#00ff88]" />
              <span className="text-gray-300">Network: Connected</span>
            </div>
            <div style={{
              position:'absolute', bottom:'-72px', left:'50%', transform:'translateX(-50%)',
              backgroundColor:'#1a1f2e', border:'1px solid #374151', borderRadius:'8px',
              padding:'8px 12px', width:'200px', zIndex:9999, pointerEvents:'none',
              opacity:0, transition:'opacity 0.2s'
            }} className="group-hover:opacity-100!">
              <p style={{color:'#00ff88', fontSize:'11px', fontWeight:700, margin:'0 0 2px 0'}}>📡 Network Monitoring</p>
              <p style={{color:'#9ca3af', fontSize:'11px', margin:0}}>Live traffic capture active. Real-time packet analysis enabled.</p>
            </div>
          </div>

        </div>
        
        {/* Live Toggle */}
        <Button
          onClick={toggleLive}
          className={`flex items-center gap-2 px-4 py-2 rounded-lg font-semibold transition-all ${
            isLive 
              ? 'bg-[#00ff88] text-black hover:bg-[#00cc6a]' 
              : 'bg-gray-700 text-gray-300 hover:bg-gray-600'
          }`}
        >
          <div className={`w-2 h-2 rounded-full ${isLive ? 'bg-black animate-pulse' : 'bg-gray-400'}`} />
          {isLive ? 'LIVE' : 'PAUSED'}
        </Button>

        {/* Notification Bell */}
        <div className="relative">
          <Button
            variant="ghost" size="icon"
            className="text-gray-400 hover:text-white relative"
            onClick={() => { setShowNotifications(!showNotifications); setShowSettings(false); }}
          >
            <Bell className="w-5 h-5" />
            {alerts.length > 0 && (
              <span className="absolute -top-1 -right-1 w-4 h-4 bg-red-500 rounded-full text-white text-xs flex items-center justify-center">
                {alerts.length > 9 ? '9+' : alerts.length}
              </span>
            )}
          </Button>
          {showNotifications && (
            <NotificationPanel onClose={() => setShowNotifications(false)} alerts={alerts} />
          )}
        </div>

        {/* Settings */}
        <div className="relative">
          <Button
            variant="ghost" size="icon"
            className="text-gray-400 hover:text-white"
            onClick={() => { setShowSettings(!showSettings); setShowNotifications(false); }}
          >
            <Settings className="w-5 h-5" />
          </Button>
          {showSettings && (
            <SettingsPanel onClose={() => setShowSettings(false)} settings={settings} onSave={onSaveSettings} />
          )}
        </div>
      </div>
    </div>
  </header>
  );
};

const StatCard = ({ 
  title, 
  value, 
  icon: Icon, 
  trend, 
  trendUp, 
  color,
  subtitle 
}: { 
  title: string; 
  value: string | number; 
  icon: React.ElementType; 
  trend?: string;
  trendUp?: boolean;
  color: string;
  subtitle?: string;
}) => (
  <Card className="cyber-card glass overflow-hidden">
    <CardContent className="p-5">
      <div className="flex items-start justify-between">
        <div>
          <p className="text-sm text-gray-400 mb-1">{title}</p>
          <h3 className="text-2xl font-bold text-white">{value}</h3>
          {subtitle && <p className="text-xs text-gray-500 mt-1">{subtitle}</p>}
          {trend && (
            <div className={`flex items-center gap-1 mt-2 text-xs ${trendUp ? 'text-[#00ff88]' : 'text-[#ff4757]'}`}>
              {trendUp ? <TrendingUp className="w-3 h-3" /> : <TrendingDown className="w-3 h-3" />}
              <span>{trend}</span>
            </div>
          )}
        </div>
        <div 
          className="p-3 rounded-lg"
          style={{ background: `${color}20`, border: `1px solid ${color}40` }}
        >
          <Icon className="w-6 h-6" style={{ color }} />
        </div>
      </div>
    </CardContent>
  </Card>
);

const TrafficChart = ({ data }: { data: TrafficData[] }) => (
  <Card className="cyber-card glass">
    <CardHeader className="pb-2">
      <div className="flex items-center justify-between">
        <CardTitle className="text-lg font-semibold text-white flex items-center gap-2">
          <Activity className="w-5 h-5 text-[#00ff88]" />
          Real-Time Traffic Monitor
        </CardTitle>
        <div className="flex items-center gap-4 text-xs">
          <div className="flex items-center gap-2">
            <span className="w-3 h-1 bg-[#00ff88] rounded" />
            <span className="text-gray-400">Packets</span>
          </div>
          <div className="flex items-center gap-2">
            <span className="w-3 h-1 bg-[#ff4757] rounded" />
            <span className="text-gray-400">Threats</span>
          </div>
        </div>
      </div>
    </CardHeader>
    <CardContent>
      <ResponsiveContainer width="100%" height={250}>
        <AreaChart data={data}>
          <defs>
            <linearGradient id="colorPackets" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#00ff88" stopOpacity={0.3}/>
              <stop offset="95%" stopColor="#00ff88" stopOpacity={0}/>
            </linearGradient>
            <linearGradient id="colorThreats" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#ff4757" stopOpacity={0.3}/>
              <stop offset="95%" stopColor="#ff4757" stopOpacity={0}/>
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#2d3748" opacity={0.5} />
          <XAxis 
            dataKey="time" 
            stroke="#6b7280" 
            fontSize={10}
            tickLine={false}
          />
          <YAxis 
            stroke="#6b7280" 
            fontSize={10}
            tickLine={false}
            axisLine={false}
          />
          <Tooltip 
            contentStyle={{ 
              background: 'rgba(10, 14, 26, 0.95)', 
              border: '1px solid #2d3748',
              borderRadius: '8px',
              color: '#fff'
            }}
          />
          <Area 
            type="monotone" 
            dataKey="packets" 
            stroke="#00ff88" 
            fillOpacity={1} 
            fill="url(#colorPackets)" 
            strokeWidth={2}
          />
          <Area 
            type="monotone" 
            dataKey="threats" 
            stroke="#ff4757" 
            fillOpacity={1} 
            fill="url(#colorThreats)" 
            strokeWidth={2}
          />
        </AreaChart>
      </ResponsiveContainer>
    </CardContent>
  </Card>
);

const ProtocolChart = () => {
  const CustomTooltip = ({ active, payload }: any) => {
    if (active && payload && payload.length) {
      const d = payload[0].payload;
      return (
        <div style={{
          backgroundColor:'#0d1117', border:`1px solid ${d.color}`,
          borderRadius:'8px', padding:'10px 14px', boxShadow:'0 8px 24px rgba(0,0,0,0.6)'
        }}>
          <p style={{color: d.color, fontWeight:700, fontSize:'13px', margin:'0 0 4px 0'}}>{d.name}</p>
          <p style={{color:'white', fontSize:'13px', margin:0}}>
            <span style={{fontWeight:700}}>{d.value}%</span> of traffic
          </p>
        </div>
      );
    }
    return null;
  };

  return (
  <Card className="cyber-card glass h-full">
    <CardHeader className="pb-2">
      <CardTitle className="text-lg font-semibold text-white flex items-center gap-2">
        <Zap className="w-5 h-5 text-[#00d4ff]" />
        Protocol Distribution
      </CardTitle>
    </CardHeader>
    <CardContent>
      <ResponsiveContainer width="100%" height={200}>
        <PieChart>
          <Pie
            data={protocolData}
            cx="50%"
            cy="50%"
            innerRadius={50}
            outerRadius={80}
            paddingAngle={5}
            dataKey="value"
          >
            {protocolData.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.color} />
            ))}
          </Pie>
          <Tooltip content={<CustomTooltip />} />
        </PieChart>
      </ResponsiveContainer>
      <div className="flex flex-wrap justify-center gap-3 mt-2">
        {protocolData.map((item) => (
          <div key={item.name} className="flex items-center gap-1 text-xs">
            <span className="w-2 h-2 rounded-full" style={{ background: item.color }} />
            <span className="text-gray-400">{item.name}</span>
            <span className="text-white font-semibold">{item.value}%</span>
          </div>
        ))}
      </div>
    </CardContent>
  </Card>
  );
};

const AttackTypeChart = () => (
  <Card className="cyber-card glass h-full">
    <CardHeader className="pb-2">
      <CardTitle className="text-lg font-semibold text-white flex items-center gap-2">
        <AlertTriangle className="w-5 h-5 text-[#ff4757]" />
        Attack Types
      </CardTitle>
    </CardHeader>
    <CardContent>
      <ResponsiveContainer width="100%" height={200}>
        <BarChart data={attackTypeData} layout="vertical">
          <CartesianGrid strokeDasharray="3 3" stroke="#2d3748" opacity={0.3} horizontal={false} />
          <XAxis type="number" stroke="#6b7280" fontSize={10} />
          <YAxis dataKey="name" type="category" stroke="#6b7280" fontSize={10} width={70} />
          <Tooltip 
            contentStyle={{ 
              background: 'rgba(10, 14, 26, 0.95)', 
              border: '1px solid #2d3748',
              borderRadius: '8px',
              color: '#fff'
            }}
          />
          <Bar dataKey="count" radius={[0, 4, 4, 0]}>
            {attackTypeData.map((entry, index) => (
              <Cell key={`cell-${index}`} fill={entry.color} />
            ))}
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </CardContent>
  </Card>
);

const ThreatLog = ({ threats }: { threats: Threat[] }) => {
  const [search, setSearch] = useState('');
  const [showFilter, setShowFilter] = useState(false);
  const [severityFilter, setSeverityFilter] = useState<string>('all');
  const [typeFilter, setTypeFilter] = useState<string>('all');

  const filteredThreats = threats.filter(t => {
    const matchesSearch = !search || 
      t.sourceIP.includes(search) || 
      t.type.toLowerCase().includes(search.toLowerCase()) ||
      t.country.toLowerCase().includes(search.toLowerCase());
    const matchesSeverity = severityFilter === 'all' || t.severity === severityFilter;
    const matchesType = typeFilter === 'all' || t.type === typeFilter;
    return matchesSearch && matchesSeverity && matchesType;
  });

  const activeFilters = (severityFilter !== 'all' ? 1 : 0) + (typeFilter !== 'all' ? 1 : 0);

  const getSeverityColor = (severity: Threat['severity']) => {
    switch (severity) {
      case 'critical': return 'bg-[#ff4757] text-white';
      case 'high': return 'bg-[#ffa502] text-black';
      case 'medium': return 'bg-[#00d4ff] text-black';
      default: return 'bg-[#00ff88] text-black';
    }
  };

  const getTypeIcon = (type: Threat['type']) => {
    switch (type) {
      case 'DDoS': return <Zap className="w-4 h-4" />;
      case 'Port Scan': return <Search className="w-4 h-4" />;
      case 'Brute Force': return <Lock className="w-4 h-4" />;
      case 'MITM': return <Activity className="w-4 h-4" />;
      default: return <CheckCircle className="w-4 h-4" />;
    }
  };

  return (
    <Card className="cyber-card glass h-full">
      <CardHeader className="pb-2">
        <div className="flex items-center justify-between">
          <CardTitle className="text-lg font-semibold text-white flex items-center gap-2">
            <Shield className="w-5 h-5 text-[#ff4757]" />
            Threat Detection Log
          </CardTitle>
          <div className="flex items-center gap-2" style={{position:'relative'}}>
            <Input 
              placeholder="Filter threats..." 
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-40 h-8 bg-[#1a1f2e] border-[#2d3748] text-white text-sm"
            />
            {/* Filter Button */}
            <div style={{position:'relative'}}>
              <button
                onClick={() => setShowFilter(!showFilter)}
                style={{
                  display:'flex', alignItems:'center', justifyContent:'center',
                  width:'32px', height:'32px', borderRadius:'6px', border:'none', cursor:'pointer',
                  backgroundColor: activeFilters > 0 ? '#00ff88' : '#1a1f2e',
                  color: activeFilters > 0 ? 'black' : '#9ca3af',
                  position:'relative'
                }}
              >
                <Filter size={16} />
                {activeFilters > 0 && (
                  <span style={{
                    position:'absolute', top:'-6px', right:'-6px',
                    width:'16px', height:'16px', borderRadius:'50%',
                    backgroundColor:'#ff4757', color:'white',
                    fontSize:'10px', display:'flex', alignItems:'center', justifyContent:'center', fontWeight:700
                  }}>{activeFilters}</span>
                )}
              </button>

              {/* Filter Dropdown */}
              {showFilter && (
                <div style={{
                  position:'absolute', top:'36px', right:0, width:'220px', zIndex:9999,
                  backgroundColor:'#0d1117', border:'1px solid #374151',
                  borderRadius:'10px', boxShadow:'0 20px 40px rgba(0,0,0,0.8)', padding:'12px'
                }}>
                  {/* Severity Filter */}
                  <div style={{marginBottom:'14px'}}>
                    <p style={{color:'#6b7280', fontSize:'11px', fontWeight:600, textTransform:'uppercase', letterSpacing:'0.05em', marginBottom:'8px'}}>Severity</p>
                    <div style={{display:'flex', flexWrap:'wrap', gap:'6px'}}>
                      {['all','critical','high','medium','low'].map(s => (
                        <button key={s} onClick={() => setSeverityFilter(s)} style={{
                          padding:'3px 10px', borderRadius:'20px', fontSize:'12px', fontWeight:600,
                          cursor:'pointer', border:'1px solid',
                          backgroundColor: severityFilter === s ? 
                            s === 'critical' ? '#ff4757' : s === 'high' ? '#ffa502' : s === 'medium' ? '#00d4ff' : s === 'low' ? '#00ff88' : '#00ff88'
                            : 'transparent',
                          color: severityFilter === s ? (s === 'all' || s === 'low' || s === 'medium' || s === 'high' ? 'black' : 'white') : '#9ca3af',
                          borderColor: severityFilter === s ?
                            s === 'critical' ? '#ff4757' : s === 'high' ? '#ffa502' : s === 'medium' ? '#00d4ff' : '#00ff88'
                            : '#374151'
                        }}>
                          {s === 'all' ? 'All' : s.charAt(0).toUpperCase() + s.slice(1)}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Type Filter */}
                  <div style={{marginBottom:'14px'}}>
                    <p style={{color:'#6b7280', fontSize:'11px', fontWeight:600, textTransform:'uppercase', letterSpacing:'0.05em', marginBottom:'8px'}}>Threat Type</p>
                    <div style={{display:'flex', flexWrap:'wrap', gap:'6px'}}>
                      {['all','DDoS','Port Scan','Brute Force','MITM','Normal'].map(t => (
                        <button key={t} onClick={() => setTypeFilter(t)} style={{
                          padding:'3px 10px', borderRadius:'20px', fontSize:'12px', fontWeight:600,
                          cursor:'pointer', border:'1px solid',
                          backgroundColor: typeFilter === t ? '#8b5cf6' : 'transparent',
                          color: typeFilter === t ? 'white' : '#9ca3af',
                          borderColor: typeFilter === t ? '#8b5cf6' : '#374151'
                        }}>
                          {t === 'all' ? 'All' : t}
                        </button>
                      ))}
                    </div>
                  </div>

                  {/* Results count + Reset */}
                  <div style={{display:'flex', alignItems:'center', justifyContent:'space-between', paddingTop:'10px', borderTop:'1px solid #374151'}}>
                    <span style={{color:'#6b7280', fontSize:'12px'}}>{filteredThreats.length} results</span>
                    <button onClick={() => { setSeverityFilter('all'); setTypeFilter('all'); setShowFilter(false); }} style={{
                      color:'#ff4757', fontSize:'12px', background:'none', border:'none', cursor:'pointer', fontWeight:600
                    }}>Reset</button>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      </CardHeader>
      <CardContent>
        <ScrollArea className="h-[300px]">
          <div className="space-y-2">
            <AnimatePresence>
              {filteredThreats.map((threat, index) => (
                <motion.div
                  key={threat.id}
                  initial={{ opacity: 0, x: -20 }}
                  animate={{ opacity: 1, x: 0 }}
                  exit={{ opacity: 0, x: 20 }}
                  transition={{ duration: 0.2, delay: index * 0.05 }}
                  className="p-3 rounded-lg bg-[#1a1f2e] border border-[#2d3748] hover:border-[#ff4757]50 transition-colors"
                >
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-3">
                      <div className={`p-2 rounded-lg ${threat.type === 'Normal' ? 'bg-[#00ff88]20 text-[#00ff88]' : 'bg-[#ff4757]20 text-[#ff4757]'}`}>
                        {getTypeIcon(threat.type)}
                      </div>
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="text-white font-medium text-sm">{threat.type}</span>
                          <Badge className={`text-xs ${getSeverityColor(threat.severity)}`}>
                            {threat.severity.toUpperCase()}
                          </Badge>
                        </div>
                        <div className="flex items-center gap-3 text-xs text-gray-400 mt-1">
                          <span className="flex items-center gap-1">
                            <Globe className="w-3 h-3" />
                            {threat.sourceIP}
                          </span>
                          <span>→</span>
                          <span>{threat.destinationIP}</span>
                          <span className="flex items-center gap-1">
                            <MapPin className="w-3 h-3" />
                            {threat.country}
                          </span>
                        </div>
                      </div>
                    </div>
                    <div className="text-right">
                      <div className="text-xs text-gray-400">
                        {new Date(threat.timestamp).toLocaleTimeString()}
                      </div>
                      <div className="text-xs text-[#00ff88] mt-1">
                        {threat.confidence}% confidence
                      </div>
                    </div>
                  </div>
                </motion.div>
              ))}
            </AnimatePresence>
          </div>
        </ScrollArea>
      </CardContent>
    </Card>
  );
};

const WorldMap = ({ threats }: { threats: Threat[] }) => {
  const maliciousThreats = threats.filter(t => t.type !== 'Normal' && t.lat && t.lng);
  const mapRef = useRef<HTMLDivElement>(null);
  const leafletMap = useRef<any>(null);
  const markersRef = useRef<any[]>([]);

  useEffect(() => {
    if (!mapRef.current || leafletMap.current) return;

    // Dynamically load Leaflet CSS
    if (!document.getElementById('leaflet-css')) {
      const link = document.createElement('link');
      link.id = 'leaflet-css';
      link.rel = 'stylesheet';
      link.href = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.css';
      document.head.appendChild(link);
    }

    // Dynamically load Leaflet JS
    const script = document.createElement('script');
    script.src = 'https://unpkg.com/leaflet@1.9.4/dist/leaflet.js';
    script.onload = () => {
      const L = (window as any).L;
      const map = L.map(mapRef.current, {
        center: [20, 0],
        zoom: 2,
        zoomControl: true,
        attributionControl: false,
        minZoom: 1,
        maxZoom: 6,
      });

      L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
        attribution: '&copy; CartoDB',
        subdomains: 'abcd',
      }).addTo(map);

      leafletMap.current = map;
    };
    document.head.appendChild(script);

    return () => {
      if (leafletMap.current) {
        leafletMap.current.remove();
        leafletMap.current = null;
      }
    };
  }, []);

  // Add/update markers when threats change
  useEffect(() => {
    if (!leafletMap.current) return;
    const L = (window as any).L;
    if (!L) return;

    // Clear old markers
    markersRef.current.forEach(m => m.remove());
    markersRef.current = [];

    maliciousThreats.slice(0, 20).forEach(threat => {
      const color = threat.severity === 'critical' ? '#ff4757' :
                    threat.severity === 'high' ? '#ffa502' : '#00d4ff';

      const icon = L.divIcon({
        className: '',
        html: `<div style="
          width:14px; height:14px; border-radius:50%;
          background:${color}; border:2px solid white;
          box-shadow:0 0 8px ${color};
          animation: ping 1.5s ease-in-out infinite;
        "></div>`,
        iconSize: [14, 14],
        iconAnchor: [7, 7],
      });

      const marker = L.marker([threat.lat, threat.lng], { icon })
        .addTo(leafletMap.current)
        .bindPopup(`
          <div style="background:#0d1117;color:white;padding:8px;border-radius:6px;min-width:160px;font-family:monospace">
            <b style="color:${color}">${threat.type}</b><br/>
            🌍 ${threat.country}<br/>
            📡 ${threat.sourceIP}<br/>
            🎯 Confidence: ${threat.confidence}%<br/>
            ⚠️ Severity: ${threat.severity}
          </div>
        `, { className: 'leaflet-dark-popup' });

      markersRef.current.push(marker);
    });
  }, [maliciousThreats.length]);

  return (
    <Card className="cyber-card glass h-full">
      <CardHeader className="pb-2">
        <CardTitle className="text-lg font-semibold text-white flex items-center gap-2">
          <Globe className="w-5 h-5 text-[#00d4ff]" />
          Global Threat Map
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div style={{position:'relative', borderRadius:'8px', overflow:'hidden', border:'1px solid #2d3748'}}>
          <div ref={mapRef} style={{height:'350px', width:'100%', backgroundColor:'#0d1117'}} />

          {/* Stats overlay */}
          <div style={{position:'absolute', top:'12px', right:'12px', zIndex:1000,
            backgroundColor:'rgba(13,17,23,0.9)', border:'1px solid #2d3748',
            borderRadius:'8px', padding:'10px 14px', backdropFilter:'blur(8px)'}}>
            <p style={{color:'#9ca3af', fontSize:'11px', margin:'0 0 2px 0'}}>Active Threats</p>
            <p style={{color:'#ff4757', fontSize:'22px', fontWeight:700, margin:0}}>{maliciousThreats.length}</p>
          </div>

          {/* Legend */}
          <div style={{position:'absolute', bottom:'12px', left:'12px', zIndex:1000,
            backgroundColor:'rgba(13,17,23,0.9)', border:'1px solid #2d3748',
            borderRadius:'8px', padding:'10px 14px', backdropFilter:'blur(8px)'}}>
            <p style={{color:'#9ca3af', fontSize:'11px', margin:'0 0 6px 0'}}>Threat Severity</p>
            {[['#ff4757','Critical'],['#ffa502','High'],['#00d4ff','Medium']].map(([color, label]) => (
              <div key={label} style={{display:'flex', alignItems:'center', gap:'6px', marginBottom:'3px'}}>
                <div style={{width:'8px', height:'8px', borderRadius:'50%', backgroundColor:color}} />
                <span style={{color:'#d1d5db', fontSize:'11px'}}>{label}</span>
              </div>
            ))}
          </div>
        </div>
      </CardContent>
    </Card>
  );
};

const SystemHealth = () => {
  const metrics = [
    { name: 'CPU Usage', value: 45, color: '#00ff88' },
    { name: 'Memory', value: 62, color: '#00d4ff' },
    { name: 'Network I/O', value: 78, color: '#ffa502' },
    { name: 'Disk', value: 32, color: '#8b5cf6' },
  ];
  
  return (
    <Card className="cyber-card glass">
      <CardHeader className="pb-2">
        <CardTitle className="text-lg font-semibold text-white flex items-center gap-2">
          <Cpu className="w-5 h-5 text-[#00ff88]" />
          System Health
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="space-y-4">
          {metrics.map((metric) => (
            <div key={metric.name}>
              <div className="flex justify-between text-sm mb-1">
                <span className="text-gray-400">{metric.name}</span>
                <span className="text-white font-semibold">{metric.value}%</span>
              </div>
              <div className="h-2 bg-[#1a1f2e] rounded-full overflow-hidden">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${metric.value}%` }}
                  transition={{ duration: 1, ease: 'easeOut' }}
                  className="h-full rounded-full"
                  style={{ background: metric.color }}
                />
              </div>
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
};

const ModelAccuracy = () => {
  const accuracy = 94.7;
  const precision = 92.3;
  const recall = 89.8;
  const f1Score = 91.0;
  
  return (
    <Card className="cyber-card glass">
      <CardHeader className="pb-2">
        <CardTitle className="text-lg font-semibold text-white flex items-center gap-2">
          <CheckCircle className="w-5 h-5 text-[#00ff88]" />
          AI Model Performance
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div className="grid grid-cols-2 gap-4">
          <div className="text-center p-3 bg-[#1a1f2e] rounded-lg border border-[#2d3748]">
            <div className="text-3xl font-bold text-[#00ff88]">{accuracy}%</div>
            <div className="text-xs text-gray-400 mt-1">Accuracy</div>
          </div>
          <div className="text-center p-3 bg-[#1a1f2e] rounded-lg border border-[#2d3748]">
            <div className="text-3xl font-bold text-[#00d4ff]">{precision}%</div>
            <div className="text-xs text-gray-400 mt-1">Precision</div>
          </div>
          <div className="text-center p-3 bg-[#1a1f2e] rounded-lg border border-[#2d3748]">
            <div className="text-3xl font-bold text-[#ffa502]">{recall}%</div>
            <div className="text-xs text-gray-400 mt-1">Recall</div>
          </div>
          <div className="text-center p-3 bg-[#1a1f2e] rounded-lg border border-[#2d3748]">
            <div className="text-3xl font-bold text-[#8b5cf6]">{f1Score}%</div>
            <div className="text-xs text-gray-400 mt-1">F1 Score</div>
          </div>
        </div>
        <div className="mt-4 p-3 bg-[#00ff88]10 rounded-lg border border-[#00ff88]30">
          <div className="flex items-center gap-2 text-sm">
            <CheckCircle className="w-4 h-4 text-[#00ff88]" />
            <span className="text-[#00ff88]">Model is performing optimally</span>
          </div>
          <p className="text-xs text-gray-400 mt-1">Last trained: 2 days ago on CICIDS2017 dataset</p>
        </div>
      </CardContent>
    </Card>
  );
};

const AlertPanel = ({ alerts }: { alerts: Alert[] }) => (
  <div className="fixed top-20 right-4 z-50 space-y-2 w-80">
    <AnimatePresence>
      {alerts.map((alert) => (
        <motion.div
          key={alert.id}
          initial={{ opacity: 0, x: 100 }}
          animate={{ opacity: 1, x: 0 }}
          exit={{ opacity: 0, x: 100 }}
          className={`p-4 rounded-lg border backdrop-blur-md ${
            alert.type === 'error' 
              ? 'bg-[#ff4757]20 border-[#ff4757] text-[#ff4757]' 
              : alert.type === 'warning'
              ? 'bg-[#ffa502]20 border-[#ffa502] text-[#ffa502]'
              : 'bg-[#00ff88]20 border-[#00ff88] text-[#00ff88]'
          }`}
        >
          <div className="flex items-start gap-3">
            {alert.type === 'error' ? <AlertTriangle className="w-5 h-5 flex-shrink-0" /> :
             alert.type === 'warning' ? <AlertTriangle className="w-5 h-5 flex-shrink-0" /> :
             <CheckCircle className="w-5 h-5 flex-shrink-0" />}
            <div>
              <p className="text-sm font-medium">{alert.message}</p>
              <p className="text-xs opacity-70 mt-1">{alert.timestamp}</p>
            </div>
          </div>
        </motion.div>
      ))}
    </AnimatePresence>
  </div>
);

// Main App Component
function App() {
  const [isLive, setIsLive] = useState(true);
  const [settings, setSettings] = useState<AppSettings>(loadSettings());
  const [trafficData, setTrafficData] = useState<TrafficData[]>(generateTrafficData());
  const [threats, setThreats] = useState<Threat[]>([]);
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [stats, setStats] = useState({
    totalPackets: 1245893,
    threatsBlocked: 2847,
    activeConnections: 342,
    bandwidth: 847.5,
  });

  // Apply dark mode to entire page
  useEffect(() => {
    if (settings.darkMode) {
      document.documentElement.classList.add('dark');
      document.documentElement.classList.remove('light');
      document.body.style.backgroundColor = '#0a0e1a';
      document.body.style.color = '#ffffff';
    } else {
      document.documentElement.classList.add('light');
      document.documentElement.classList.remove('dark');
      document.body.style.backgroundColor = '#f1f5f9';
      document.body.style.color = '#0f172a';
    }
  }, [settings.darkMode]);

  const handleSaveSettings = (s: AppSettings) => {
    setSettings(s);
    localStorage.setItem('netguard_settings', JSON.stringify(s));
  };
  
  // Generate alerts
  const addAlert = useCallback((message: string, type: Alert['type'], confidence?: number) => {
    const threshold = settings.alertThreshold;
    if (confidence !== undefined && confidence < threshold) return;
    const newAlert: Alert = {
      id: `ALERT-${Date.now()}`,
      message,
      type,
      timestamp: new Date().toLocaleTimeString(),
    };
    setAlerts(prev => [newAlert, ...prev].slice(0, settings.maxAlerts));
    if (settings.soundAlerts && type === 'error') playAlertSound();
    if (settings.desktopNotifications && 'Notification' in window && Notification.permission === 'granted') {
      new Notification('NetGuard AI Alert', { body: message });
    }
    setTimeout(() => {
      setAlerts(prev => prev.filter(a => a.id !== newAlert.id));
    }, 5000);
  }, [settings]);
  
  // Simulate real-time updates
  useEffect(() => {
    if (!isLive) return;
    
    const interval = setInterval(() => {
      // Update traffic data
      setTrafficData(prev => {
        const newData = [...prev.slice(1), {
          time: new Date().toLocaleTimeString('en-US', { 
            hour12: false, 
            hour: '2-digit', 
            minute: '2-digit', 
            second: '2-digit' 
          }),
          packets: Math.floor(Math.random() * 5000) + 1000,
          threats: Math.floor(Math.random() * 50),
          bandwidth: Math.floor(Math.random() * 100) + 20,
        }];
        return newData;
      });
      
      // Update stats
      setStats(prev => ({
        totalPackets: prev.totalPackets + Math.floor(Math.random() * 1000),
        threatsBlocked: prev.threatsBlocked + (Math.random() > 0.7 ? 1 : 0),
        activeConnections: Math.max(200, Math.min(500, prev.activeConnections + Math.floor(Math.random() * 20) - 10)),
        bandwidth: Math.max(100, Math.min(1000, prev.bandwidth + (Math.random() * 100 - 50))),
      }));
      
      // Add new threat occasionally
      if (Math.random() > 0.7) {
        const newThreat = generateThreat(threats.length);
        setThreats(prev => [newThreat, ...prev].slice(0, 50));
        
        if (newThreat.type !== 'Normal') {
          addAlert(`${newThreat.type} attack detected from ${newThreat.country}!`, 'error');
        }
      }
    }, settings.updateInterval * 1000);
    
    return () => clearInterval(interval);
  }, [isLive, threats.length, addAlert, settings.updateInterval]);
  
  // Initialize with some data
  useEffect(() => {
    const initialThreats = Array.from({ length: 10 }, (_, i) => generateThreat(i));
    setThreats(initialThreats);
    addAlert('NetGuard AI Dashboard initialized', 'success');
  }, [addAlert]);
  
  return (
    <div className="min-h-screen grid-pattern" style={{
      backgroundColor: settings.darkMode ? '#0a0e1a' : '#f1f5f9',
      color: settings.darkMode ? '#ffffff' : '#0f172a',
      transition: 'background-color 0.3s ease, color 0.3s ease'
    }}>
      <Header isLive={isLive} toggleLive={() => setIsLive(!isLive)} alerts={alerts} settings={settings} onSaveSettings={handleSaveSettings} />
      {/* AlertPanel removed - alerts still visible in notification bell */}
      
      <main className="p-6">
        {/* Stats Row */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-6">
          <StatCard
            title="Total Packets Analyzed"
            value={stats.totalPackets.toLocaleString()}
            icon={Activity}
            trend="+12.5%"
            trendUp={true}
            color="#00ff88"
            subtitle="Since system start"
          />
          <StatCard
            title="Threats Blocked"
            value={stats.threatsBlocked.toLocaleString()}
            icon={Shield}
            trend="+5.2%"
            trendUp={true}
            color="#ff4757"
            subtitle="Last 24 hours"
          />
          <StatCard
            title="Active Connections"
            value={stats.activeConnections}
            icon={Wifi}
            trend="-2.1%"
            trendUp={false}
            color="#00d4ff"
            subtitle="Real-time monitoring"
          />
          <StatCard
            title="Bandwidth Usage"
            value={`${stats.bandwidth.toFixed(1)} Mbps`}
            icon={Server}
            trend="+8.7%"
            trendUp={true}
            color="#ffa502"
            subtitle="Network throughput"
          />
        </div>
        
        {/* Main Dashboard Grid */}
        {/* Main Dashboard Grid - Traffic Chart full width */}
        <div className="mb-6">
          <TrafficChart data={trafficData} />
        </div>

        {/* Protocol & Attack Charts Row */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-6">
          <ProtocolChart />
          <AttackTypeChart />
        </div>
        
        {/* Second Row */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-6">
          {/* Threat Log */}
          <div className="lg:col-span-2">
            <ThreatLog threats={threats} />
          </div>
          
          {/* World Map */}
          <div>
            <WorldMap threats={threats} />
          </div>
        </div>
        
        {/* Third Row - System Health & Model Performance */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <SystemHealth />
          <ModelAccuracy />
        </div>

        {/* Gen AI Row */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mt-6">
          <ThreatChatbot threats={threats} stats={stats} />
          <ThreatReportGenerator threats={threats} stats={stats} />
        </div>
      </main>
      
      {/* Footer */}
      <footer className="glass-strong mt-6 px-6 py-4">
        <div className="flex items-center justify-between text-sm text-gray-400">
          <div className="flex items-center gap-4">
            <span>NetGuard AI v1.0</span>
            <span>|</span>
            <span>Powered by TensorFlow & Scapy</span>
          </div>
          <div className="flex items-center gap-4">
            <span className="flex items-center gap-2">
              <Clock className="w-4 h-4" />
              Uptime: 3d 14h 22m
            </span>
            <span>|</span>
            <span>Net Navigators Module 2025-2026</span>
          </div>
        </div>
      </footer>
    </div>
  );
}

// ─── Gen AI: Threat Analyst Chatbot ───────────────────────────────────────────
const ThreatChatbot = ({ threats, stats }: { threats: Threat[]; stats: any }) => {
  const [messages, setMessages] = useState<{role:'user'|'assistant'; text:string}[]>([
    { role:'assistant', text:"Hi! I'm your AI Threat Analyst. Ask me anything about your network security — current threats, attack explanations, or recommendations." }
  ]);
  const [input, setInput] = useState('');
  const [loading, setLoading] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [messages]);

  const buildContext = () => {
    const recent = threats.slice(0, 10).map(t =>
      `${t.type} (${t.severity}) from ${t.country} [${t.sourceIP}] confidence:${t.confidence}%`
    ).join('\n');
    return `You are a cybersecurity AI analyst for NetGuard AI dashboard. Current stats: ${stats.totalPackets} packets analyzed, ${stats.threatsBlocked} threats blocked, ${stats.activeConnections} active connections. Recent threats:\n${recent || 'No threats yet.'}\nAnswer concisely and helpfully.`;
  };

  const sendMessage = async () => {
    if (!input.trim() || loading) return;
    const userMsg = input.trim();
    setInput('');
    setMessages(prev => [...prev, { role:'user', text:userMsg }]);
    setLoading(true);

    try {
      const res = await fetch('http://localhost:5000/api/ai/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message: userMsg, context: buildContext() })
      });
      const data = await res.json();
      setMessages(prev => [...prev, { role:'assistant', text: data.success ? data.reply : `❌ Error: ${data.error}` }]);
    } catch {
      setMessages(prev => [...prev, { role:'assistant', text:'Connection error. Make sure the backend is running.' }]);
    }
    setLoading(false);
  };

  const suggestions = [
    "What's the most dangerous threat right now?",
    "Explain what a DDoS attack is",
    "What actions should I take?",
    "Summarize today's activity",
  ];

  return (
    <Card className="cyber-card glass h-full">
      <CardHeader className="pb-2">
        <CardTitle className="text-lg font-semibold text-white flex items-center gap-2">
          <span style={{fontSize:'18px'}}>🤖</span>
          AI Threat Analyst
          <span style={{fontSize:'11px', backgroundColor:'#8b5cf6', color:'white', padding:'2px 8px', borderRadius:'20px', fontWeight:600}}>Gen AI</span>
        </CardTitle>
      </CardHeader>
      <CardContent style={{display:'flex', flexDirection:'column', height:'420px'}}>

        {/* Messages */}
        <div ref={scrollRef} style={{flex:1, overflowY:'auto', marginBottom:'10px', display:'flex', flexDirection:'column', gap:'10px'}}>
          {messages.map((m, i) => (
            <div key={i} style={{display:'flex', justifyContent: m.role === 'user' ? 'flex-end' : 'flex-start'}}>
              <div style={{
                maxWidth:'85%', padding:'10px 14px', borderRadius:'12px', fontSize:'13px', lineHeight:'1.5',
                backgroundColor: m.role === 'user' ? '#8b5cf6' : '#1a1f2e',
                color: 'white',
                borderBottomRightRadius: m.role === 'user' ? '4px' : '12px',
                borderBottomLeftRadius: m.role === 'assistant' ? '4px' : '12px',
                border: m.role === 'assistant' ? '1px solid #2d3748' : 'none',
              }}>
                {m.role === 'assistant' && <span style={{fontSize:'11px', color:'#8b5cf6', fontWeight:700, display:'block', marginBottom:'4px'}}>🤖 AI Analyst</span>}
                {m.text}
              </div>
            </div>
          ))}
          {loading && (
            <div style={{display:'flex', justifyContent:'flex-start'}}>
              <div style={{backgroundColor:'#1a1f2e', border:'1px solid #2d3748', borderRadius:'12px', borderBottomLeftRadius:'4px', padding:'10px 14px'}}>
                <span style={{color:'#8b5cf6', fontSize:'13px'}}>Analyzing...</span>
              </div>
            </div>
          )}
        </div>

        {/* Suggestion chips */}
        {messages.length === 1 && (
          <div style={{display:'flex', flexWrap:'wrap', gap:'6px', marginBottom:'8px'}}>
            {suggestions.map(s => (
              <button key={s} onClick={() => setInput(s)} style={{
                fontSize:'11px', padding:'4px 10px', borderRadius:'20px', cursor:'pointer',
                backgroundColor:'transparent', border:'1px solid #8b5cf6', color:'#8b5cf6'
              }}>{s}</button>
            ))}
          </div>
        )}

        {/* Input */}
        <div style={{display:'flex', gap:'8px'}}>
          <input
            value={input}
            onChange={e => setInput(e.target.value)}
            onKeyDown={e => e.key === 'Enter' && sendMessage()}
            placeholder="Ask about your network security..."
            style={{
              flex:1, backgroundColor:'#1a1f2e', border:'1px solid #2d3748',
              borderRadius:'8px', padding:'8px 12px', color:'white', fontSize:'13px', outline:'none'
            }}
          />
          <button onClick={sendMessage} disabled={loading || !input.trim()} style={{
            backgroundColor:'#8b5cf6', color:'white', border:'none', borderRadius:'8px',
            padding:'8px 16px', fontSize:'13px', fontWeight:600, cursor:'pointer',
            opacity: loading || !input.trim() ? 0.5 : 1
          }}>Send</button>
        </div>
      </CardContent>
    </Card>
  );
};

// ─── Gen AI: Threat Report Generator ─────────────────────────────────────────
const ThreatReportGenerator = ({ threats, stats }: { threats: Threat[]; stats: any }) => {
  const [report, setReport] = useState('');
  const [loading, setLoading] = useState(false);
  const [generated, setGenerated] = useState(false);

  const generateReport = async () => {
    setLoading(true); setGenerated(false); setReport('');

    const threatSummary = threats.slice(0, 20).map(t =>
      `- ${t.type} | ${t.severity} severity | from ${t.country} (${t.sourceIP}) | confidence: ${t.confidence}%`
    ).join('\n');

    const prompt = `Generate a professional cybersecurity incident report based on this network data:

Total Packets Analyzed: ${stats.totalPackets.toLocaleString()}
Threats Blocked: ${stats.threatsBlocked}
Active Connections: ${stats.activeConnections}
Bandwidth: ${stats.bandwidth.toFixed(1)} Mbps

Recent Threats Detected:
${threatSummary || 'No threats detected.'}

Write a formal security report with these sections:
1. Executive Summary
2. Threat Analysis
3. Key Findings
4. Risk Assessment
5. Recommended Actions

Keep it professional, concise, and actionable.`;

    try {
      const res = await fetch('http://localhost:5000/api/ai/report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ prompt })
      });
      const data = await res.json();
      setReport(data.success ? data.report : `Error: ${data.error}`);
      setGenerated(true);
    } catch {
      setReport('Connection error. Make sure the backend is running.');
      setGenerated(true);
    }
    setLoading(false);
  };

  const copyReport = () => navigator.clipboard.writeText(report);

  const downloadReport = () => {
    const date = new Date().toLocaleDateString('en-US', { year:'numeric', month:'long', day:'numeric' });
    const reportId = `NGD-${Date.now().toString().slice(-6)}`;
    const content = `NetGuard AI - Cybersecurity Incident Report
Generated: ${date}
Report ID: ${reportId}
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

${report}

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Generated by NetGuard AI | Real-Time Network Intrusion Detection System
`;
    const blob = new Blob([content], { type: 'application/msword' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `NetGuard-Security-Report-${reportId}.doc`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <Card className="cyber-card glass h-full">
      <CardHeader className="pb-2">
        <CardTitle className="text-lg font-semibold text-white flex items-center justify-between">
          <div style={{display:'flex', alignItems:'center', gap:'8px'}}>
            <span style={{fontSize:'18px'}}>📋</span>
            AI Report Generator
            <span style={{fontSize:'11px', backgroundColor:'#00d4ff', color:'black', padding:'2px 8px', borderRadius:'20px', fontWeight:700}}>Gen AI</span>
          </div>
          <div style={{display:'flex', gap:'8px'}}>
            {generated && report && !report.startsWith('⚠️') && !report.startsWith('Error') && (
              <>
                <button onClick={copyReport} style={{
                  fontSize:'12px', padding:'5px 12px', borderRadius:'6px', cursor:'pointer',
                  backgroundColor:'transparent', border:'1px solid #374151', color:'#9ca3af'
                }}>📋 Copy</button>
                <button onClick={downloadReport} style={{
                  fontSize:'12px', padding:'5px 12px', borderRadius:'6px', cursor:'pointer',
                  backgroundColor:'#00ff88', color:'black', border:'none', fontWeight:700
                }}>⬇️ Download .doc</button>
              </>
            )}
            <button onClick={generateReport} disabled={loading} style={{
              fontSize:'12px', padding:'5px 14px', borderRadius:'6px', cursor:'pointer',
              backgroundColor:'#00d4ff', color:'black', border:'none', fontWeight:700,
              opacity: loading ? 0.6 : 1
            }}>
              {loading ? 'Generating...' : generated ? '🔄 Regenerate' : '⚡ Generate Report'}
            </button>
          </div>
        </CardTitle>
      </CardHeader>
      <CardContent>
        <div style={{
          height:'340px', overflowY:'auto', backgroundColor:'#0d1117',
          border:'1px solid #2d3748', borderRadius:'8px', padding:'16px'
        }}>
          {!generated && !loading && (
            <div style={{height:'100%', display:'flex', flexDirection:'column', alignItems:'center', justifyContent:'center', gap:'12px'}}>
              <span style={{fontSize:'48px'}}>📊</span>
              <p style={{color:'#9ca3af', fontSize:'14px', textAlign:'center'}}>
                Enter your API key and click <strong style={{color:'#00d4ff'}}>Generate Report</strong> to create an AI-powered security report.
              </p>
              <p style={{color:'#6b7280', fontSize:'12px', textAlign:'center'}}>
                Analyzes {threats.length} threats and {stats.totalPackets.toLocaleString()} packets
              </p>
            </div>
          )}
          {loading && (
            <div style={{height:'100%', display:'flex', flexDirection:'column', alignItems:'center', justifyContent:'center', gap:'12px'}}>
              <span style={{fontSize:'48px'}}>🤖</span>
              <p style={{color:'#00d4ff', fontSize:'14px'}}>AI is analyzing threat data...</p>
              <p style={{color:'#6b7280', fontSize:'12px'}}>Generating professional security report</p>
            </div>
          )}
          {generated && (
            <pre style={{color:'#e2e8f0', fontSize:'12px', lineHeight:'1.7', whiteSpace:'pre-wrap', fontFamily:'monospace', margin:0}}>
              {report}
            </pre>
          )}
        </div>
      </CardContent>
    </Card>
  );
};

export default App;
