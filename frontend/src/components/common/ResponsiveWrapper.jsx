import React from 'react';

/**
 * ResponsiveWrapper - Handles responsive layout for content
 * Ensures content doesn't overflow on small screens
 */
export const ResponsiveWrapper = ({ 
  children, 
  className = '',
  padding = true,
  maxWidth = 'full'
}) => {
  const paddingClass = padding ? 'p-3 sm:p-4 lg:p-6' : '';
  const maxWidthClass = maxWidth === 'full' ? 'max-w-full' : `max-w-${maxWidth}`;

  return (
    <div className={`w-full min-w-0 ${paddingClass} ${maxWidthClass} ${className}`}>
      {children}
    </div>
  );
};

/**
 * ResponsiveTable - Wrapper for tables to make them horizontally scrollable on mobile
 */
export const ResponsiveTable = ({ children, className = '' }) => {
  return (
    <div className={`overflow-x-auto -mx-3 sm:-mx-4 lg:-mx-6 ${className}`}>
      <div className="inline-block min-w-full align-middle">
        <div className="overflow-hidden shadow ring-1 ring-black ring-opacity-5 sm:rounded-lg">
          {children}
        </div>
      </div>
    </div>
  );
};

/**
 * ResponsiveCard - Responsive card component with proper spacing
 */
export const ResponsiveCard = ({ 
  children, 
  className = '',
  padding = true,
  shadow = true
}) => {
  const paddingClass = padding ? 'p-4 sm:p-6' : '';
  const shadowClass = shadow ? 'shadow-md' : '';

  return (
    <div className={`bg-white rounded-lg ${shadowClass} ${paddingClass} w-full ${className}`}>
      {children}
    </div>
  );
};

/**
 * ResponsiveGrid - Responsive grid layout
 */
export const ResponsiveGrid = ({ 
  children, 
  cols = { xs: 1, sm: 2, md: 3, lg: 4 },
  gap = 4,
  className = '' 
}) => {
  const gapClass = `gap-${gap}`;
  const colsClass = `grid-cols-${cols.xs} sm:grid-cols-${cols.sm} md:grid-cols-${cols.md} lg:grid-cols-${cols.lg}`;

  return (
    <div className={`grid ${colsClass} ${gapClass} w-full ${className}`}>
      {children}
    </div>
  );
};

/**
 * ResponsiveStack - Vertical stack with responsive spacing
 */
export const ResponsiveStack = ({ 
  children, 
  spacing = 4,
  className = '' 
}) => {
  const spaceClass = `space-y-${spacing}`;

  return (
    <div className={`flex flex-col ${spaceClass} w-full ${className}`}>
      {children}
    </div>
  );
};

/**
 * ResponsiveContainer - Main container with responsive max-width
 */
export const ResponsiveContainer = ({ 
  children, 
  size = 'full', // 'sm', 'md', 'lg', 'xl', '2xl', 'full'
  className = '' 
}) => {
  const sizeClasses = {
    sm: 'max-w-screen-sm',
    md: 'max-w-screen-md',
    lg: 'max-w-screen-lg',
    xl: 'max-w-screen-xl',
    '2xl': 'max-w-screen-2xl',
    full: 'max-w-full'
  };

  return (
    <div className={`mx-auto w-full px-3 sm:px-4 lg:px-6 ${sizeClasses[size]} ${className}`}>
      {children}
    </div>
  );
};
