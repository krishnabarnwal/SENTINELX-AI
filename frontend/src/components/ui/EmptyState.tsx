import React from 'react';
import { Inbox } from 'lucide-react';

interface EmptyStateProps {
  title: string;
  description: string;
  action?: React.ReactNode;
  icon?: React.ReactNode;
}

export const EmptyState: React.FC<EmptyStateProps> = ({
  title,
  description,
  action,
  icon,
}) => (
  <div className="flex flex-col items-center justify-center rounded-lg border border-dashed border-[#202C3C] bg-[#101722]/60 px-6 py-12 text-center">
    <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-md border border-[#202C3C] bg-[#151E2B] text-[#94A3B8]">
      {icon ?? <Inbox className="h-5 w-5" />}
    </div>
    <h3 className="text-sm font-semibold text-[#F1F5F9]">{title}</h3>
    <p className="mt-1 max-w-md text-xs text-[#94A3B8]">{description}</p>
    {action && <div className="mt-4">{action}</div>}
  </div>
);
