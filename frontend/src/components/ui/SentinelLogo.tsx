import React from 'react';

interface SentinelLogoProps {
  size?: number;
  className?: string;
}

export const SentinelLogo: React.FC<SentinelLogoProps> = ({
  size = 28,
  className = '',
}) => {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 32 32"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="sxShieldGrad" x1="4" y1="2" x2="28" y2="30" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#14B8A6" />
          <stop offset="100%" stopColor="#60A5FA" />
        </linearGradient>
      </defs>
      <path
        d="M16 2.5L27.5 7.2V15.4C27.5 22.3 22.6 27.9 16 29.8C9.4 27.9 4.5 22.3 4.5 15.4V7.2L16 2.5Z"
        fill="#111A27"
        stroke="url(#sxShieldGrad)"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M16 6.8L23.5 9.9V15.3C23.5 20.1 20.3 24.1 16 25.6C11.7 24.1 8.5 20.1 8.5 15.3V9.9L16 6.8Z"
        fill="#162130"
        stroke="#253244"
        strokeWidth="1.15"
      />
      <path
        d="M12.2 12.2L19.8 19.8M19.8 12.2L12.2 19.8"
        stroke="#2DD4BF"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <circle cx="16" cy="16" r="2.2" fill="#60A5FA" />
    </svg>
  );
};
