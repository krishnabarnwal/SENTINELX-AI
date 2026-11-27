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
      <path
        d="M16 2.5L27.5 7.2V15.4C27.5 22.3 22.6 27.9 16 29.8C9.4 27.9 4.5 22.3 4.5 15.4V7.2L16 2.5Z"
        fill="#101722"
        stroke="#14B8A6"
        strokeWidth="1.75"
        strokeLinejoin="round"
      />
      <path
        d="M16 6.8L23.5 9.9V15.3C23.5 20.1 20.3 24.1 16 25.6C11.7 24.1 8.5 20.1 8.5 15.3V9.9L16 6.8Z"
        fill="#151E2B"
        stroke="#202C3C"
        strokeWidth="1.2"
      />
      <path
        d="M12.2 12.2L19.8 19.8M19.8 12.2L12.2 19.8"
        stroke="#14B8A6"
        strokeWidth="2"
        strokeLinecap="round"
      />
      <circle cx="16" cy="16" r="2" fill="#3B82F6" />
    </svg>
  );
};
