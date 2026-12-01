'use client';
import { useEffect } from 'react';
import { useRouter } from 'next/navigation';
import { useAuth, useLoader } from '@/lib/hooks';
import { listAdminOrgs, listAdminUsers } from '@/lib/api';
import { Card, EmptyState, ErrorBanner, fmtTime, Loading, PageHeader, tdCls, thCls } from '@/components/ui';

export default function AdminPage() {
  const { token, isPlatformAdmin, sessionLoading } = useAuth();
  const router = useRouter();
  const users = useLoader((t) => listAdminUsers(t), isPlatformAdmin ? token : undefined);
  const orgs = useLoader((t) => listAdminOrgs(t), isPlatformAdmin ? token : undefined);

  useEffect(() => {
    if (!sessionLoading && !isPlatformAdmin) router.replace('/dashboard');
  }, [sessionLoading, isPlatformAdmin, router]);

  if (sessionLoading || !isPlatformAdmin) return null;

  const orgList = orgs.data?.orgs ?? [];
  const userList = users.data?.users ?? [];

  return (
    <div className="space-y-6">
      <PageHeader title="Admin" subtitle="Platform administration: organizations and users." />
      <ErrorBanner message={users.error || orgs.error} onRetry={() => { users.reload(); orgs.reload(); }} />

      <p className="text-sm text-neutral-400">
        There are no invites or passwords: people sign in with Google, and access is granted with their roles in the
        identity hub. A person appears here after their first sign-in.
      </p>

      <Card title="Organizations">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <caption className="sr-only">Organizations</caption>
            <thead><tr className="border-b border-neutral-800">
              {['Name', 'Members', 'Tokens', 'Keys'].map((h) => <th key={h} scope="col" className={thCls}>{h}</th>)}
            </tr></thead>
            <tbody>
              {orgList.map((o) => (
                <tr key={o.id} className="border-b border-neutral-800/50">
                  <td className={`${tdCls} text-neutral-100`}>{o.name}</td>
                  <td className={tdCls}>{o.member_count ?? o.members ?? '—'}</td>
                  <td className={tdCls}>{o.token_count ?? o.tokens ?? '—'}</td>
                  <td className={tdCls}>{o.key_count ?? o.keys ?? '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {orgs.loading && !orgs.data && <Loading />}
        {!orgs.loading && !orgs.error && orgList.length === 0 && <EmptyState title="No organizations yet" />}
      </Card>

      <Card title="Users">
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <caption className="sr-only">Users</caption>
            <thead><tr className="border-b border-neutral-800">
              {['Email', 'Platform role', 'Status', 'Org', 'Joined'].map((h) => <th key={h} scope="col" className={thCls}>{h}</th>)}
            </tr></thead>
            <tbody>
              {userList.map((u) => (
                <tr key={u.id} className="border-b border-neutral-800/50">
                  <td className={`${tdCls} text-neutral-100`}>{u.email}</td>
                  <td className={tdCls}>{u.role}</td>
                  <td className={tdCls}>{u.status}</td>
                  <td className={tdCls}>{u.org ? `${u.org.name} (${u.org.role})` : '—'}</td>
                  <td className={`${tdCls} text-xs`}>{fmtTime(u.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {users.loading && !users.data && <Loading />}
        {!users.loading && !users.error && userList.length === 0 && <EmptyState title="No users yet" />}
      </Card>
    </div>
  );
}
