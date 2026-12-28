'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import SectionTabs from '@/components/layout/SectionTabs';
import { Bell, Check, RefreshCw, ExternalLink } from 'lucide-react';
import { ApiError, fetchNotifications, markNotificationRead } from '@/lib/api';
import { AppNotification } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { useAuth } from '@/components/auth/AuthProvider';

export default function NotificationsPage() {
  const { authStatus } = useAuth();
  const [items, setItems] = useState<AppNotification[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [unreadOnly, setUnreadOnly] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchNotifications(unreadOnly);
      setItems(res.items);
      setUnreadCount(res.unread_count);
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load notifications.', status });
    } finally {
      setLoading(false);
    }
  }, [unreadOnly]);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadData();
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadData]);

  async function handleMarkRead(id: string) {
    try {
      await markNotificationRead(id);
      await loadData();
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to update notification.', status });
    }
  }

  return (
    <Shell>
    <div className="space-y-6">
      <SectionTabs group="remediation" />
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <Bell className="w-6 h-6 text-[#8A6D2B]" />
            In-App Notifications
            {unreadCount > 0 && (
              <span className="px-2 py-0.5 rounded-full bg-[#B42318] text-white text-xs font-mono-code">
                {unreadCount} unread
              </span>
            )}
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Persistent alerts for remediation assignments, approaching SLA deadlines, SLA breaches, verification outcomes, and expired risk exceptions.
          </p>
        </div>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-1.5 text-xs font-medium cursor-pointer">
            <input
              type="checkbox"
              checked={unreadOnly}
              onChange={(e) => setUnreadOnly(e.target.checked)}
            />
            Unread Only
          </label>
          <button
            type="button"
            onClick={loadData}
            className="px-3 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#282828]"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        </div>
      </div>

      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadData} />}

      <div className="card-cream divide-y divide-[#EAE3D2]">
        {loading ? (
          <div className="p-8 text-center text-xs text-[#6B6558]">Loading notifications...</div>
        ) : items.length === 0 ? (
          <div className="p-10 text-center text-xs text-[#6B6558]">
            No notifications match the current view.
          </div>
        ) : (
          items.map((n) => (
            <div
              key={n.id}
              className={`p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
                n.is_read ? 'opacity-75' : 'bg-[#FAF5E8]'
              }`}
            >
              <div className="space-y-1">
                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded bg-[#F0EAE0] border border-[#DFD7C5] font-mono-code text-[10px]">
                    {n.notification_type}
                  </span>
                  <h3 className="text-xs font-bold text-[#141414]">{n.title}</h3>
                  {!n.is_read && (
                    <span className="px-1.5 py-0.2 rounded bg-[#B89A5A] text-[#111111] text-[10px] font-bold">
                      NEW
                    </span>
                  )}
                </div>
                <p className="text-xs text-[#413C32]">{n.message}</p>
                <div className="text-[10px] font-mono-code text-[#7D7565]">
                  {new Date(n.created_at * 1000).toLocaleString()}
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                {n.finding_id && (
                  <Link
                    href={`/remediation/${encodeURIComponent(n.finding_id)}`}
                    className="px-3 py-1.5 rounded bg-[#111111] text-[#F7F4EC] text-[11px] font-semibold inline-flex items-center gap-1 hover:bg-[#282828]"
                  >
                    Open Finding
                    <ExternalLink className="w-3 h-3" />
                  </Link>
                )}
                {!n.is_read && (
                  <button
                    type="button"
                    onClick={() => handleMarkRead(n.id)}
                    className="px-3 py-1.5 rounded border border-[#D4CBB8] text-[11px] font-semibold hover:bg-[#EAE3D2] inline-flex items-center gap-1"
                  >
                    <Check className="w-3 h-3" />
                    Mark Read
                  </button>
                )}
              </div>
            </div>
          ))
        )}
      </div>
    </div>
    </Shell>
  );
}
