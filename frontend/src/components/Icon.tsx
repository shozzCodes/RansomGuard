import type { ReactNode } from 'react';

const PATHS: Record<string, ReactNode> = {
  alert: (<><path d="M12 3.5 21 19.5H3z" /><path d="M12 10v4.5M12 17.2v.1" /></>),
  eye: (<><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z" /><circle cx="12" cy="12" r="2.8" /></>),
  check: (<><circle cx="12" cy="12" r="9" /><path d="m8 12.3 2.6 2.6L16.2 9.4" /></>),
  search: (<><circle cx="10.5" cy="10.5" r="6.5" /><path d="m15.5 15.5 5 5" /></>),
  upload: <path d="M12 16V4M7 8.5 12 4l5 4.5M4.5 15v4.5h15V15" />,
  download: <path d="M12 4v12M7 11.5 12 16l5-4.5M4.5 19.5h15" />,
  clock: (<><circle cx="12" cy="12" r="9" /><path d="M12 7v5.2l3.3 2" /></>),
  file: (<><path d="M6 3.5h8l4 4v13H6z" /><path d="M14 3.5v4h4M9 12.5h6M9 16h6" /></>),
  sliders: (<><path d="M4 7h10M18 7h2M4 17h2M10 17h10" /><circle cx="16" cy="7" r="2" /><circle cx="8" cy="17" r="2" /></>),
  sun: (<><circle cx="12" cy="12" r="4" /><path d="M12 2.5v2.2M12 19.3v2.2M2.5 12h2.2M19.3 12h2.2M5.3 5.3l1.6 1.6M17.1 17.1l1.6 1.6M18.7 5.3l-1.6 1.6M6.9 17.1l-1.6 1.6" /></>),
  moon: <path d="M20 14.5A8.5 8.5 0 0 1 9.5 4 8.5 8.5 0 1 0 20 14.5z" />,
  monitor: (<><rect x="3" y="4.5" width="18" height="12" rx="1.5" /><path d="M8.5 20h7M12 16.5V20" /></>),
  logout: <path d="M10 4.5H5.5v15H10M14 8l4 4-4 4M18 12H9.5" />,
  trash: <path d="M4.5 6.5h15M9 6.5V4h6v2.5M6.5 6.5l.8 13h9.4l.8-13M10 10.5v6M14 10.5v6" />,
  back: <path d="M19 12H5M11 6l-6 6 6 6" />,
  menu: <path d="M4 7h16M4 12h16M4 17h16" />,
  x: <path d="M6 6l12 12M18 6 6 18" />,
  info: (<><circle cx="12" cy="12" r="9" /><path d="M12 11v5.5M12 7.8v.1" /></>),
  layers: (<><path d="m12 3.5 9 4.5-9 4.5L3 8z" /><path d="m3 12.5 9 4.5 9-4.5M3 16.5l9 4.5 9-4.5" /></>),
  gauge: (<><path d="M4 18a8.5 8.5 0 1 1 16 0" /><path d="m12 18 4-6" /></>),
};

export type IconName = keyof typeof PATHS;

export function Icon({ name, className = 'icon' }: { name: IconName; className?: string }) {
  return (
    <svg className={className} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75"
      strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {PATHS[name]}
    </svg>
  );
}

export function BrandMark({ className = 'brand__mark' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 32 32" aria-hidden="true" focusable="false">
      <rect width="32" height="32" rx="7" fill="#1b2f3f" />
      <path d="M6 21h20" stroke="#8fb4cf" strokeWidth="2" strokeLinecap="round" />
      <path d="M9 21v-3M13 21v-3M17 21v-3M21 21v-3M25 21v-3" stroke="#8fb4cf" strokeWidth="1.5" strokeLinecap="round" />
      <path d="M19 8l4 8h-8z" fill="#ff7a70" />
    </svg>
  );
}
