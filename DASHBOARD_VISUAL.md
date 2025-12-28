# Dashboard Visual Overview

## Color Scheme

The dashboard features a modern gradient-based design:

### Main Background
- Linear gradient from purple (#667eea) to dark purple (#764ba2)

### Stat Cards (4 gradient variations)
1. **Total Devices**: Purple gradient (#667eea → #764ba2)
2. **Online Devices**: Pink gradient (#f093fb → #f5576c)
3. **Blocked Domains**: Blue gradient (#4facfe → #00f2fe)
4. **Blocked IPs**: Green gradient (#43e97b → #38f9d7)

### Log Types (Color-coded)
- **Traffic**: Blue (#4facfe)
- **DNS**: Green (#43e97b)
- **Blacklist**: Red (#f5576c)

## Layout Structure

```
┌─────────────────────────────────────────────────────────────────────┐
│                     ROUTER CONTROL DASHBOARD                         │
│               Intelligent Network Management & Security              │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────┐  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐
│Total Devices│  │   Online    │  │   Blocked   │  │  Blocked    │
│             │  │  Devices    │  │   Domains   │  │    IPs      │
│      4      │  │      2      │  │      5      │  │      3      │
└─────────────┘  └─────────────┘  └─────────────┘  └─────────────┘

┌───────────────────────────┐  ┌───────────────────────────────────┐
│   Connected Devices       │  │      Control Center               │
│                           │  │                                   │
│  ┌────────────────────┐   │  │  Select Device: [SmartTV   ▼]    │
│  │ SmartTV     ONLINE │   │  │  Block Type:    [Domain    ▼]    │
│  │ 10.0.0.10          │   │  │  Value:         [___________]    │
│  │ bc:e1:43:00:00:10  │   │  │                                   │
│  └────────────────────┘   │  │  [🚫 Block]  [✅ Unblock]        │
│                           │  │                                   │
│  ┌────────────────────┐   │  │  Quick Actions:                   │
│  │ Bulb       ONLINE  │   │  │  [🔄 Refresh] [📊 Details]       │
│  │ 10.0.0.20          │   │  │  [🗑️ Clear Logs]                 │
│  │ 24:0a:c4:00:00:20  │   │  │                                   │
│  └────────────────────┘   │  └───────────────────────────────────┘
│                           │
│  ┌────────────────────┐   │
│  │ Fridge    OFFLINE  │   │
│  │ 10.0.0.30          │   │
│  │ Unknown            │   │
│  └────────────────────┘   │
│                           │
│  ┌────────────────────┐   │
│  │ PC        OFFLINE  │   │
│  │ 10.0.0.40          │   │
│  │ Unknown            │   │
│  └────────────────────┘   │
└───────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                         System Logs                                  │
│                                                                      │
│  [All Logs] [Traffic] [DNS] [Blacklist]                            │
│                                                                      │
│  ┌─────────────────────────────────────────────────────────────┐   │
│  │ │ [TRAFFIC] 2024-01-15 10:23:45 - TCP 10.0.0.10 → 8.8.8.8  │   │
│  │ │ [DNS]     2024-01-15 10:23:46 - Query: google.com        │   │
│  │ │ [DNS]     2024-01-15 10:23:47 - Resolved to 142.250...   │   │
│  │ │ [TRAFFIC] 2024-01-15 10:23:48 - UDP 10.0.0.10 → ...      │   │
│  │ │ [DNS]     2024-01-15 10:23:50 - Query: netflix.com       │   │
│  │ │ [BLOCK]   2024-01-15 10:23:50 - SmartTV blocked netflix  │   │
│  │ └─────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘

                                                            ┌───┐
                                                            │ ↻ │
                                                            └───┘
                                                        Refresh Button
```

## Interactive Elements

### Hover Effects
- **Stat Cards**: Lift up slightly (translateY(-5px))
- **Device Items**: Slide right (translateX(5px))
- **Buttons**: Scale up and glow (scale(1.05) + box-shadow)

### Animations
- Smooth transitions (0.3s ease)
- Gradient backgrounds
- Shadow effects on hover
- Color changes on state

### Modal Dialog
When clicking "Show Details":
```
┌─────────────────────────────────────────┐
│  ×                                       │
│  Device Details                          │
│                                          │
│  Name:   SmartTV                         │
│  IP:     10.0.0.10                       │
│  MAC:    bc:e1:43:00:00:10              │
│  Status: Online                          │
│                                          │
│  Blocked Domains:                        │
│  ┌──────────────┐  ┌──────────────┐     │
│  │ netflix.com  │  │ facebook.com │     │
│  └──────────────┘  └──────────────┘     │
│                                          │
│  Blocked IPs:                            │
│  ┌──────────────┐                        │
│  │  1.1.1.1     │                        │
│  └──────────────┘                        │
└─────────────────────────────────────────┘
```

## Responsive Breakpoints

### Desktop (> 1024px)
- Two-column layout for main panels
- All stat cards in one row

### Tablet (768px - 1024px)
- Two-column layout maintained
- Stat cards may wrap

### Mobile (< 768px)
- Single column layout
- Stat cards stack vertically
- Control panel below devices

## Typography

- **Headers**: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif
- **Logs**: 'Courier New', monospace
- **Size Scale**: 
  - H1: 2.5em
  - H2: 1.5em
  - Body: 1em
  - Small: 0.9em

## Shadow & Depth

- **Cards**: 0 10px 40px rgba(0, 0, 0, 0.2)
- **Hover**: 0 5px 20px rgba(0, 0, 0, 0.1)
- **Buttons**: 0 5px 20px with accent color opacity

## Accessibility Features

- High contrast text on gradient backgrounds
- Clear visual indicators for online/offline status
- Large, easy-to-click buttons
- Keyboard navigation support
- Clear error/success messages with color + text
