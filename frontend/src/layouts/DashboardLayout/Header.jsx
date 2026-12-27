import React, { useState, useEffect, useRef } from 'react';
import { Bell, LogOut, User, Menu } from 'lucide-react';
import LogoMark from '../../components/common/LogoMark';
import { NotificationsCenter } from '../../components/notifications/NotificationsCenter';
import { useAuth } from '../../context/AuthContext';
import { useDashboard } from '../../context/DashboardContext';
import { listNotifications, markRead } from '../../services/api/notificationsAPI';
import { useNotificationInbox } from '../../hooks/useNotificationInbox';
import { SeverityBadge, CategoryIcon, relativeTime, useOpenLink } from '../../components/notifications/notificationUi';
import { useTranslation } from '../../hooks/useTranslation';
import LanguageSwitcher from '../../components/LanguageSwitcher';

export const Header = () => {
  const { t } = useTranslation('common');
  const { user, logout } = useAuth();
  const [showNotifications, setShowNotifications] = useState(false);
  const [showNotificationsCenter, setShowNotificationsCenter] = useState(false);
  const [showUserMenu, setShowUserMenu] = useState(false);
  const [recentNotifications, setRecentNotifications] = useState([]);
  const [recentStatus, setRecentStatus] = useState('idle'); // idle | loading | error
  const { count: unreadCount, capped: unreadCapped, refresh: refreshUnread } = useNotificationInbox({ enabled: Boolean(user) });
  const openLink = useOpenLink();
  const { setActiveTab, isSidebarOpen, setIsSidebarOpen } = useDashboard();

  const notificationsRef = useRef(null);
  const userMenuRef = useRef(null);

  // Close dropdowns when clicking outside
  useEffect(() => {
    const handleClickOutside = (event) => {
      if (notificationsRef.current && !notificationsRef.current.contains(event.target)) {
        setShowNotifications(false);
      }
      if (userMenuRef.current && !userMenuRef.current.contains(event.target)) {
        setShowUserMenu(false);
      }
    };

    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
  }, []);

  const handleProfileClick = () => {
    setActiveTab('profile');
    setShowUserMenu(false); // Close the user menu
  };

  // The newest notifications, fetched each time the dropdown opens.
  const fetchRecentNotifications = async () => {
    setRecentStatus('loading');
    try {
      const page = await listNotifications({ limit: 5 });
      setRecentNotifications(page.items || []);
      setRecentStatus('idle');
    } catch {
      setRecentStatus('error');
    }
  };

  useEffect(() => {
    if (showNotifications) fetchRecentNotifications();
  }, [showNotifications]);

  const handleNotificationClick = async (notification) => {
    if (!notification.read_at) {
      try {
        await markRead([notification.id]);
        setRecentNotifications(prev =>
          prev.map(n => (n.id === notification.id ? { ...n, read_at: new Date().toISOString() } : n))
        );
        refreshUnread();
      } catch {
        // The badge refreshes on the next poll.
      }
    }
    if (openLink(notification)) setShowNotifications(false);
  };

  const formatTimestamp = (timestamp) => relativeTime(timestamp, t);

  return (
    <>
      <header className="bg-white border-b border-gray-200 sticky top-0 z-10">
        <div className="px-3 sm:px-4 lg:px-6 py-3 sm:py-4">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 sm:gap-4 min-w-0">
              {/* Hamburger menu for mobile */}
              <button
                onClick={() => setIsSidebarOpen(!isSidebarOpen)}
                aria-label={t('navigation.menu', 'Menu')}
                aria-expanded={isSidebarOpen}
                className="lg:hidden p-2 hover:bg-gray-100 rounded-lg transition flex-shrink-0"
              >
                <Menu className="w-5 h-5 text-gray-600" aria-hidden="true" />
              </button>

              <div className="flex items-center gap-1.5 sm:gap-2 min-w-0">
                <LogoMark className="w-7 h-7 sm:w-9 sm:h-9 flex-shrink-0" />
                <h1 className="text-lg sm:text-xl lg:text-2xl font-bold text-gray-900 truncate">SecureStor</h1>
              </div>
            </div>
            
            <div className="flex items-center gap-1 sm:gap-2 lg:gap-3">
              {/* Notifications */}
              <div className="relative" ref={notificationsRef}>
                <button
                  onClick={() => setShowNotifications(!showNotifications)}
                  aria-label={unreadCount > 0
                    ? `${t('notifications:bell.label')}, ${t('notifications:bell.unread', { n: unreadCapped || unreadCount > 99 ? '99+' : unreadCount })}`
                    : t('notifications:bell.label')}
                  aria-expanded={showNotifications}
                  className="p-2 hover:bg-gray-100 rounded-lg transition relative"
                >
                  <Bell className="w-5 h-5 text-gray-600" aria-hidden="true" />
                  {unreadCount > 0 && (
                    <span aria-hidden="true" className="absolute top-0.5 right-0.5 min-w-[18px] h-[18px] bg-red-500 text-white text-xs font-semibold rounded-full flex items-center justify-center px-1">
                      {unreadCapped || unreadCount > 99 ? '99+' : unreadCount}
                    </span>
                  )}
                </button>

                {/* Notifications Dropdown - Enhanced */}
                {showNotifications && (
                  <div className="absolute right-0 mt-2 w-[calc(100vw-2rem)] sm:w-96 max-w-md bg-white rounded-lg shadow-xl border border-gray-200 z-50">
                    <div className="px-4 py-3 border-b border-gray-200 bg-gradient-to-r from-blue-50 to-indigo-50">
                      <div className="flex items-center justify-between">
                        <h3 className="font-semibold text-gray-900">{t('notifications:bell.label')}</h3>
                        {unreadCount > 0 && (
                          <span className="px-2 py-0.5 bg-red-100 text-red-800 text-xs font-semibold rounded-full">
                            {t('notifications:bell.unread', { n: unreadCapped || unreadCount > 99 ? '99+' : unreadCount })}
                          </span>
                        )}
                      </div>
                    </div>
                    <div className="max-h-[400px] overflow-y-auto">
                      {recentStatus === 'error' ? (
                        <p className="px-4 py-6 text-center text-sm text-gray-600">{t('notifications:bell.loadFailed')}</p>
                      ) : recentNotifications.length === 0 && recentStatus !== 'loading' ? (
                        <div className="flex flex-col items-center justify-center py-8 text-gray-500">
                          <Bell className="w-12 h-12 mb-2 opacity-50" aria-hidden="true" />
                          <p className="text-sm">{t('notifications:bell.empty')}</p>
                        </div>
                      ) : (
                        recentNotifications.map(notification => (
                          <button
                            type="button"
                            key={notification.id}
                            onClick={() => handleNotificationClick(notification)}
                            className={`block w-full text-left px-4 py-3 hover:bg-gray-50 border-b border-gray-100 transition ${
                              !notification.read_at ? 'bg-blue-50 border-l-4 border-l-blue-500' : ''
                            }`}
                          >
                            <div className="flex items-start gap-3">
                              <span className="mt-0.5 text-gray-600"><CategoryIcon category={notification.category} className="h-4 w-4" /></span>
                              <div className="flex-1 min-w-0">
                                <p className="text-sm font-semibold text-gray-900 mb-0.5">{notification.title}</p>
                                {notification.message && (
                                  <p className="text-sm text-gray-700 mb-1 line-clamp-2">{notification.message}</p>
                                )}
                                <div className="flex items-center justify-between gap-2">
                                  <span className="text-xs text-gray-500">{formatTimestamp(notification.created_at)}</span>
                                  <SeverityBadge severity={notification.severity} t={t} />
                                </div>
                              </div>
                            </div>
                          </button>
                        ))
                      )}
                    </div>
                    <div className="px-4 py-3 text-center border-t border-gray-200 bg-gray-50">
                      <button 
                        onClick={() => {
                          setShowNotifications(false);
                          setShowNotificationsCenter(true);
                        }}
                        className="text-sm text-blue-600 hover:text-blue-800 font-medium transition"
                      >
                        {t('notifications:bell.showAll')} →
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* Language Switcher */}
              <div className="hidden sm:block">
                <LanguageSwitcher />
              </div>
              
              {/* User Menu */}
              <div className="relative" ref={userMenuRef}>
                <button
                  onClick={() => setShowUserMenu(!showUserMenu)}
                  className="flex items-center gap-2 p-1.5 sm:p-2 hover:bg-gray-100 rounded-lg transition"
                >
                  <div className="w-7 h-7 sm:w-8 sm:h-8 bg-gradient-to-br from-blue-500 to-purple-600 rounded-full flex items-center justify-center text-white font-semibold text-sm">
                    {user?.first_name?.charAt(0) || user?.username?.charAt(0) || 'U'}
                  </div>
                  <span className="text-sm font-medium text-gray-700 hidden lg:block max-w-[120px] truncate">
                    {user?.first_name ? `${user.first_name} ${user.last_name || ''}`.trim() : user?.username}
                  </span>
                </button>

                {/* User Dropdown */}
                {showUserMenu && (
                  <div className="absolute right-0 mt-2 w-56 bg-white rounded-lg shadow-lg border border-gray-200 z-50">
                    <div className="px-4 py-3 border-b border-gray-200">
                      <p className="text-sm font-medium text-gray-900">
                        {user?.first_name ? `${user.first_name} ${user.last_name || ''}`.trim() : user?.username}
                      </p>
                      <p className="text-sm text-gray-500">{user?.email}</p>
                    </div>
                    <div className="py-1">
                      <button 
                        onClick={handleProfileClick}
                        className="flex items-center px-4 py-2 text-sm text-gray-700 hover:bg-gray-100 w-full text-left"
                      >
                        <User className="w-4 h-4 mr-3" />
                        {t('navigation.profile')}
                      </button>
                      <button
                        onClick={() => {
                          logout();
                          setShowUserMenu(false);
                        }}
                        className="flex items-center px-4 py-2 text-sm text-gray-700 hover:bg-gray-100 w-full text-left"
                      >
                        <LogOut className="w-4 h-4 mr-3" />
                        {t('navigation.logout')}
                      </button>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        </div>
      </header>

      {/* Notifications Center */}
      <NotificationsCenter
        isOpen={showNotificationsCenter}
        onChanged={refreshUnread}
        onClose={() => {
          setShowNotificationsCenter(false);
          refreshUnread();
        }}
      />
    </>
  );
};