'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import Shell from '@/components/layout/Shell';
import {
  HardDrive,
  Plus,
  Search,
  RefreshCw,
  Edit3,
  Archive,
  X,
  Globe,
  ShieldAlert,
  ExternalLink,
  CheckCircle2,
} from 'lucide-react';
import {
  ApiError,
  archiveAsset,
  createAsset,
  fetchAssetDetail,
  fetchAssetsPaged,
  updateAsset,
} from '@/lib/api';
import { AssetCreatePayload, AssetDetailResponse, AssetRecord } from '@/types/api';
import { AuthOrErrorBanner } from '@/components/common/AuthOrErrorBanner';
import { getRiskBandColor } from '@/lib/utils';
import { useAuth } from '@/components/auth/AuthProvider';

const ASSET_TYPES = [
  'Server',
  'Workstation',
  'Laptop',
  'Cloud instance',
  'Container',
  'Network device',
  'Database',
  'Application',
  'Other',
];
const ENVIRONMENTS = ['Development', 'Testing', 'Staging', 'Production'];
const CRITICALITIES = ['Low', 'Medium', 'High', 'Critical'];

interface FormState {
  asset_id: string;
  asset_name: string;
  asset_type: string;
  hostname: string;
  ip_address: string;
  operating_system: string;
  environment: string;
  business_criticality: string;
  owner: string;
  owner_team: string;
  business_unit: string;
  location: string;
  affected_software_csv: string;
  tags_csv: string;
  description: string;
  internet_facing: boolean;
  contains_sensitive_data: boolean;
  patch_available: boolean;
}

const EMPTY_FORM: FormState = {
  asset_id: '',
  asset_name: '',
  asset_type: 'Server',
  hostname: '',
  ip_address: '',
  operating_system: 'Ubuntu 22.04 LTS',
  environment: 'Production',
  business_criticality: 'High',
  owner: '',
  owner_team: 'SecOps',
  business_unit: '',
  location: '',
  affected_software_csv: '',
  tags_csv: '',
  description: '',
  internet_facing: false,
  contains_sensitive_data: false,
  patch_available: true,
};

export default function AssetsPage() {
  const { authStatus } = useAuth();
  const [items, setItems] = useState<AssetRecord[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 20;

  const [search, setSearch] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [envFilter, setEnvFilter] = useState('');
  const [critFilter, setCritFilter] = useState('');
  const [sortBy, setSortBy] = useState('created_desc');
  const [includeArchived, setIncludeArchived] = useState(false);

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ msg: string; status?: number } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [showForm, setShowForm] = useState(false);
  const [editingAssetId, setEditingAssetId] = useState<string | null>(null);
  const [form, setForm] = useState<FormState>(EMPTY_FORM);
  const [saving, setSaving] = useState(false);

  const [selectedDetail, setSelectedDetail] = useState<AssetDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const loadRequestId = useRef(0);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(search), 300);
    return () => clearTimeout(timer);
  }, [search]);

  const loadAssets = useCallback(async () => {
    const requestId = ++loadRequestId.current;
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAssetsPaged({
        search: debouncedSearch.trim() || undefined,
        environment: envFilter || undefined,
        business_criticality: critFilter || undefined,
        include_archived: includeArchived,
        sort_by: sortBy,
        page,
        page_size: pageSize,
      });
      if (requestId !== loadRequestId.current) return;
      setItems(res.items);
      setTotal(res.total);
    } catch (err: unknown) {
      if (requestId !== loadRequestId.current) return;
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load assets.', status });
    } finally {
      if (requestId === loadRequestId.current) setLoading(false);
    }
  }, [debouncedSearch, envFilter, critFilter, includeArchived, sortBy, page]);

  useEffect(() => {
    if (authStatus !== 'authenticated') return;
    let active = true;
    Promise.resolve().then(() => {
      if (active) void loadAssets();
    });
    return () => {
      active = false;
    };
  }, [authStatus, loadAssets]);

  function openCreateForm() {
    setEditingAssetId(null);
    setForm(EMPTY_FORM);
    setShowForm(true);
    setNotice(null);
  }

  function openEditForm(asset: AssetRecord) {
    setEditingAssetId(asset.asset_id);
    setForm({
      asset_id: asset.asset_id,
      asset_name: asset.asset_name,
      asset_type: asset.asset_type,
      hostname: asset.hostname || '',
      ip_address: asset.ip_address || '',
      operating_system: asset.operating_system || asset.operating_environment || '',
      environment: asset.environment,
      business_criticality: asset.business_criticality,
      owner: asset.owner || '',
      owner_team: asset.owner_team || 'SecOps',
      business_unit: asset.business_unit || '',
      location: asset.location || '',
      affected_software_csv: (asset.affected_software || [])
        .filter((s) => s.trim().toLowerCase() !== 'unknown')
        .join(', '),
      tags_csv: (asset.tags || []).join(', '),
      description: asset.description || '',
      internet_facing: asset.internet_facing,
      contains_sensitive_data: asset.contains_sensitive_data,
      patch_available: asset.patch_available,
    });
    setShowForm(true);
  }

  async function handleFormSubmit(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const softwareList = form.affected_software_csv
        .split(',')
        .map((s) => s.trim())
        .filter((s) => Boolean(s) && s.toLowerCase() !== 'unknown');
      const tagsList = form.tags_csv
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);

      if (editingAssetId) {
        await updateAsset(editingAssetId, {
          asset_name: form.asset_name.trim(),
          asset_type: form.asset_type,
          hostname: form.hostname.trim() || undefined,
          ip_address: form.ip_address.trim() || undefined,
          operating_system: form.operating_system.trim() || undefined,
          operating_environment: form.operating_system.trim() || 'Linux',
          environment: form.environment,
          business_criticality: form.business_criticality,
          owner: form.owner.trim() || undefined,
          owner_team: form.owner_team.trim() || 'SecOps',
          business_unit: form.business_unit.trim() || undefined,
          location: form.location.trim() || undefined,
          affected_software: softwareList,
          tags: tagsList,
          description: form.description.trim() || undefined,
          internet_facing: form.internet_facing,
          contains_sensitive_data: form.contains_sensitive_data,
          patch_available: form.patch_available,
        });
        setNotice(`Updated asset '${form.asset_name}'.`);
      } else {
        const payload: AssetCreatePayload = {
          asset_id: form.asset_id.trim() || undefined,
          asset_name: form.asset_name.trim(),
          asset_type: form.asset_type,
          hostname: form.hostname.trim() || undefined,
          ip_address: form.ip_address.trim() || undefined,
          operating_system: form.operating_system.trim() || undefined,
          operating_environment: form.operating_system.trim() || 'Linux',
          environment: form.environment,
          business_criticality: form.business_criticality,
          owner: form.owner.trim() || undefined,
          owner_team: form.owner_team.trim() || 'SecOps',
          business_unit: form.business_unit.trim() || undefined,
          location: form.location.trim() || undefined,
          affected_software: softwareList,
          tags: tagsList,
          description: form.description.trim() || undefined,
          internet_facing: form.internet_facing,
          contains_sensitive_data: form.contains_sensitive_data,
          patch_available: form.patch_available,
        };
        await createAsset(payload);
        setNotice(`Registered asset '${form.asset_name}'.`);
      }
      setShowForm(false);
      await loadAssets();
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Asset save failed.', status });
    } finally {
      setSaving(false);
    }
  }

  async function handleArchive(asset: AssetRecord) {
    setError(null);
    setNotice(null);
    try {
      await archiveAsset(asset.asset_id);
      setNotice(`Archived asset '${asset.asset_name}'.`);
      if (selectedDetail?.asset_id === asset.asset_id) {
        setSelectedDetail(null);
      }
      await loadAssets();
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Archive failed.', status });
    }
  }

  async function openDetail(assetId: string) {
    setDetailLoading(true);
    try {
      const detail = await fetchAssetDetail(assetId);
      setSelectedDetail(detail);
    } catch (err: unknown) {
      const status = err instanceof ApiError ? err.status : undefined;
      setError({ msg: err instanceof Error ? err.message : 'Failed to load asset detail.', status });
    } finally {
      setDetailLoading(false);
    }
  }

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <Shell>
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-[#141414] flex items-center gap-2.5">
            <HardDrive className="w-6 h-6 text-[#8A6D2B]" />
            Enterprise Asset Inventory
          </h1>
          <p className="text-xs text-[#6B6558] mt-1">
            Organization-isolated IT assets with exposure posture, vulnerability summaries, and audit history.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={loadAssets}
            className="px-3 py-2 rounded-lg bg-[#F7F4EC] border border-[#D4CBB8] text-xs font-semibold text-[#141414] hover:bg-[#EAE3D2] flex items-center gap-1.5"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
          <button
            type="button"
            onClick={openCreateForm}
            className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold hover:bg-[#282828] flex items-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5 text-[#B89A5A]" />
            Register Asset
          </button>
        </div>
      </div>

      {notice && (
        <div className="p-3 rounded-lg bg-[#F0FDF4] border border-[#BBF7D0] text-xs text-[#166534] flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {error && <AuthOrErrorBanner error={error.msg} status={error.status} onRetry={loadAssets} />}

      {/* Search & Filter Bar */}
      <div className="card-cream p-4 grid grid-cols-1 md:grid-cols-6 gap-3 items-center">
        <div className="md:col-span-2 relative">
          <Search className="w-3.5 h-3.5 text-[#7D7565] absolute left-3 top-2.5" />
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search name, hostname, IP, ID..."
            className="w-full pl-8 pr-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
          />
        </div>
        <select
          value={envFilter}
          onChange={(e) => {
            setEnvFilter(e.target.value);
            setPage(1);
          }}
          className="px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Environments</option>
          {ENVIRONMENTS.map((env) => (
            <option key={env} value={env}>
              {env}
            </option>
          ))}
        </select>
        <select
          value={critFilter}
          onChange={(e) => {
            setCritFilter(e.target.value);
            setPage(1);
          }}
          className="px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="">All Criticalities</option>
          {CRITICALITIES.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
        <select
          value={sortBy}
          onChange={(e) => setSortBy(e.target.value)}
          className="px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
        >
          <option value="created_desc">Newest First</option>
          <option value="criticality_desc">Criticality (High→Low)</option>
          <option value="name_asc">Name (A→Z)</option>
        </select>
        <label className="flex items-center gap-2 text-xs text-[#524C40] cursor-pointer">
          <input
            type="checkbox"
            checked={includeArchived}
            onChange={(e) => {
              setIncludeArchived(e.target.checked);
              setPage(1);
            }}
          />
          Include Archived
        </label>
      </div>

      {/* Registration / Edit Form Panel */}
      {showForm && (
        <div className="card-cream p-6 border-[#D4B56A]">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-base font-bold text-[#141414]">
              {editingAssetId ? `Edit Asset (${editingAssetId})` : 'Register New Asset'}
            </h2>
            <button
              type="button"
              onClick={() => setShowForm(false)}
              className="text-[#6B6558] hover:text-[#141414]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <form onSubmit={handleFormSubmit} className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {!editingAssetId && (
              <div>
                <label className="block text-[11px] font-semibold mb-1">Asset ID (optional)</label>
                <input
                  type="text"
                  value={form.asset_id}
                  onChange={(e) => setForm({ ...form, asset_id: e.target.value })}
                  placeholder="auto-generated if empty"
                  className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
                />
              </div>
            )}
            <div>
              <label className="block text-[11px] font-semibold mb-1">Asset Name *</label>
              <input
                type="text"
                required
                value={form.asset_name}
                onChange={(e) => setForm({ ...form, asset_name: e.target.value })}
                placeholder="e.g. prod-api-gateway-01"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Asset Type *</label>
              <select
                value={form.asset_type}
                onChange={(e) => setForm({ ...form, asset_type: e.target.value })}
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              >
                {ASSET_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Environment *</label>
              <select
                value={form.environment}
                onChange={(e) => setForm({ ...form, environment: e.target.value })}
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              >
                {ENVIRONMENTS.map((env) => (
                  <option key={env} value={env}>
                    {env}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Business Criticality *</label>
              <select
                value={form.business_criticality}
                onChange={(e) => setForm({ ...form, business_criticality: e.target.value })}
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              >
                {CRITICALITIES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Hostname</label>
              <input
                type="text"
                value={form.hostname}
                onChange={(e) => setForm({ ...form, hostname: e.target.value })}
                placeholder="api-01.corp.internal"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">IP Address</label>
              <input
                type="text"
                value={form.ip_address}
                onChange={(e) => setForm({ ...form, ip_address: e.target.value })}
                placeholder="10.20.4.12"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Operating System</label>
              <input
                type="text"
                value={form.operating_system}
                onChange={(e) => setForm({ ...form, operating_system: e.target.value })}
                placeholder="Ubuntu 22.04 LTS"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Owner</label>
              <input
                type="text"
                value={form.owner}
                onChange={(e) => setForm({ ...form, owner: e.target.value })}
                placeholder="Jane Doe"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Owner Team</label>
              <input
                type="text"
                value={form.owner_team}
                onChange={(e) => setForm({ ...form, owner_team: e.target.value })}
                placeholder="Platform Security"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Business Unit</label>
              <input
                type="text"
                value={form.business_unit}
                onChange={(e) => setForm({ ...form, business_unit: e.target.value })}
                placeholder="Core Payments"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Location / Region</label>
              <input
                type="text"
                value={form.location}
                onChange={(e) => setForm({ ...form, location: e.target.value })}
                placeholder="us-east-1"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div className="md:col-span-2">
              <label className="block text-[11px] font-semibold mb-1">
                Software Inventory (comma-separated)
              </label>
              <input
                type="text"
                value={form.affected_software_csv}
                onChange={(e) => setForm({ ...form, affected_software_csv: e.target.value })}
                placeholder="nginx 1.24, openssl 3.0.13, postgresql 15"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div>
              <label className="block text-[11px] font-semibold mb-1">Tags (comma-separated)</label>
              <input
                type="text"
                value={form.tags_csv}
                onChange={(e) => setForm({ ...form, tags_csv: e.target.value })}
                placeholder="pci-dss, tier-1"
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div className="md:col-span-3">
              <label className="block text-[11px] font-semibold mb-1">Description</label>
              <textarea
                rows={2}
                value={form.description}
                onChange={(e) => setForm({ ...form, description: e.target.value })}
                className="w-full px-3 py-1.5 text-xs rounded-lg bg-[#F7F4EC] border border-[#D4CBB8]"
              />
            </div>
            <div className="md:col-span-3 flex flex-wrap gap-6 text-xs">
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.internet_facing}
                  onChange={(e) => setForm({ ...form, internet_facing: e.target.checked })}
                />
                Internet Facing
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.contains_sensitive_data}
                  onChange={(e) => setForm({ ...form, contains_sensitive_data: e.target.checked })}
                />
                Contains Sensitive / PII Data
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={form.patch_available}
                  onChange={(e) => setForm({ ...form, patch_available: e.target.checked })}
                />
                Patch Window Available
              </label>
            </div>
            <div className="md:col-span-3 flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowForm(false)}
                className="px-4 py-2 rounded-lg border border-[#D4CBB8] text-xs font-semibold"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold hover:bg-[#282828] disabled:opacity-50"
              >
                {saving ? 'Saving...' : editingAssetId ? 'Save Changes' : 'Create Asset'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* Asset Table */}
      <div className="card-cream overflow-hidden">
        <div className="px-5 py-3 border-b border-[#E5E0D4] flex items-center justify-between text-xs text-[#6B6558]">
          <span>
            Showing <strong>{items.length}</strong> of <strong>{total}</strong> organization assets
          </span>
          <span>
            Page {page} / {totalPages}
          </span>
        </div>

        {loading ? (
          <div className="p-8 text-center text-xs text-[#6B6558]">Loading organization assets...</div>
        ) : items.length === 0 ? (
          <div className="p-8 sm:p-10 text-center text-xs text-[#6B6558] space-y-3">
            <div className="text-sm font-semibold text-[#141414]">
              {total === 0 && !search.trim() && !envFilter && !critFilter && !includeArchived
                ? 'No assets are registered yet.'
                : 'No assets match the current search and filters.'}
            </div>
            <p>
              {total === 0 && !search.trim() && !envFilter && !critFilter && !includeArchived
                ? 'Register an organization asset before importing scanner reports or SBOMs.'
                : 'Try a different search or clear the filters to see all organization assets.'}
            </p>
            <div className="flex flex-wrap justify-center gap-2">
              {total === 0 && !search.trim() && !envFilter && !critFilter && !includeArchived ? (
                <button
                  type="button"
                  onClick={openCreateForm}
                  className="px-3 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] font-semibold"
                >
                  Register Asset
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setSearch('');
                    setEnvFilter('');
                    setCritFilter('');
                    setIncludeArchived(false);
                    setPage(1);
                  }}
                  className="px-3 py-2 rounded-lg border border-[#D4CBB8] bg-white font-semibold text-[#141414]"
                >
                  Clear filters
                </button>
              )}
              <Link
                href="/scans"
                className="px-3 py-2 rounded-lg border border-[#D4CBB8] bg-white font-semibold text-[#141414]"
              >
                Go to Scanning & SBOM
              </Link>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#F4EFE2] text-[#524C40] border-b border-[#E5E0D4]">
                <tr>
                  <th className="px-4 py-3 font-semibold">Asset</th>
                  <th className="px-4 py-3 font-semibold">Type / Host</th>
                  <th className="px-4 py-3 font-semibold">Environment</th>
                  <th className="px-4 py-3 font-semibold">Criticality</th>
                  <th className="px-4 py-3 font-semibold">Findings</th>
                  <th className="px-4 py-3 font-semibold">Max Risk</th>
                  <th className="px-4 py-3 font-semibold">Owner Team</th>
                  <th className="px-4 py-3 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#EAE3D2]">
                {items.map((asset) => (
                  <tr
                    key={asset.asset_id}
                    className={`hover:bg-[#FAF7F0] transition-colors ${
                      asset.status === 'ARCHIVED' ? 'opacity-60' : ''
                    }`}
                  >
                    <td className="px-4 py-3">
                      <button
                        type="button"
                        onClick={() => openDetail(asset.asset_id)}
                        className="font-bold text-[#141414] hover:text-[#8A6D2B] text-left flex items-center gap-1.5"
                      >
                        {asset.asset_name}
                        {asset.internet_facing && (
                          <span title="Internet facing">
                            <Globe className="w-3 h-3 text-orange-700" />
                          </span>
                        )}
                      </button>
                      <div className="text-[10px] font-mono-code text-[#7D7565] flex items-center gap-1.5">
                        <span>{asset.asset_id}</span>
                        {asset.is_simulated_demo_data && (
                          <span className="px-1.5 py-0.2 bg-stone-200 text-stone-700 rounded">DEMO</span>
                        )}
                        {asset.status === 'ARCHIVED' && (
                          <span className="px-1.5 py-0.2 bg-stone-300 text-stone-800 rounded">
                            ARCHIVED
                          </span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <div className="font-medium text-[#141414]">{asset.asset_type}</div>
                      <div className="text-[11px] font-mono-code text-[#6B6558]">
                        {asset.hostname || asset.ip_address || asset.operating_environment}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <span className="px-2 py-0.5 rounded bg-[#F0EAE0] border border-[#DFD7C5] text-[11px] font-medium">
                        {asset.environment}
                      </span>
                    </td>
                    <td className="px-4 py-3">
                      <span
                        className={`px-2 py-0.5 rounded border text-[11px] font-semibold ${getRiskBandColor(
                          asset.business_criticality === 'Medium' ? 'MODERATE' : asset.business_criticality
                        )}`}
                      >
                        {asset.business_criticality} ({asset.criticality.toFixed(2)})
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono-code">
                      <span className="font-bold text-[#141414]">
                        {asset.open_findings_count ?? asset.finding_count ?? asset.vulnerability_count ?? 0}
                      </span>
                      {(asset.kev_findings_count ?? asset.kev_finding_count ?? 0) > 0 && (
                        <span className="ml-1.5 px-1.5 py-0.5 rounded bg-red-100 text-[#B42318] text-[10px] font-bold">
                          {asset.kev_findings_count ?? asset.kev_finding_count} KEV
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-3 font-mono-code">
                      {asset.max_risk_score !== null && asset.max_risk_score !== undefined
                        ? asset.max_risk_score.toFixed(2)
                        : '—'}
                    </td>
                    <td className="px-4 py-3 text-[#524C40]">
                      {asset.owner_team || 'SecOps'}
                      {asset.owner ? ` (${asset.owner})` : ''}
                    </td>
                    <td className="px-4 py-3 text-right space-x-2 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => openEditForm(asset)}
                        title="Edit asset"
                        className="p-1.5 rounded border border-[#D4CBB8] hover:bg-[#EAE3D2]"
                      >
                        <Edit3 className="w-3.5 h-3.5" />
                      </button>
                      {asset.status !== 'ARCHIVED' && (
                        <button
                          type="button"
                          onClick={() => handleArchive(asset)}
                          title="Archive asset"
                          className="p-1.5 rounded border border-[#FECACA] text-[#991B1B] hover:bg-[#FEF2F2]"
                        >
                          <Archive className="w-3.5 h-3.5" />
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {totalPages > 1 && (
          <div className="px-5 py-3 border-t border-[#E5E0D4] flex justify-end gap-2">
            <button
              type="button"
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              className="px-3 py-1 rounded border border-[#D4CBB8] text-xs disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={page >= totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="px-3 py-1 rounded border border-[#D4CBB8] text-xs disabled:opacity-40"
            >
              Next
            </button>
          </div>
        )}
      </div>

      {/* Asset Detail Drawer */}
      {(selectedDetail || detailLoading) && (
        <div className="card-cream p-6 border-[#B89A5A] space-y-4">
          <div className="flex items-start justify-between">
            <div>
              <h2 className="text-lg font-bold text-[#141414] flex items-center gap-2">
                <ShieldAlert className="w-5 h-5 text-[#8A6D2B]" />
                {detailLoading ? 'Loading Asset Details...' : selectedDetail?.asset_name}
              </h2>
              {selectedDetail && (
                <p className="text-xs font-mono-code text-[#6B6558]">
                  {selectedDetail.asset_id} • {selectedDetail.asset_type} • {selectedDetail.environment}
                </p>
              )}
            </div>
            <button
              type="button"
              onClick={() => setSelectedDetail(null)}
              className="p-1 text-[#6B6558] hover:text-[#141414]"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          {selectedDetail && (
            <>
              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
                  <div className="text-[#6B6558]">Open / Total Findings</div>
                  <div className="text-lg font-bold text-[#141414]">
                    {selectedDetail.open_findings_count ?? selectedDetail.finding_count ?? selectedDetail.vulnerability_count ?? 0}
                    {selectedDetail.vulnerability_count !== undefined && (
                      <span className="text-xs font-normal text-[#6B6558]"> / {selectedDetail.vulnerability_count}</span>
                    )}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
                  <div className="text-[#6B6558]">Ingested Scans / SBOMs</div>
                  <div className="text-lg font-bold text-[#141414]">
                    {selectedDetail.scan_count ?? selectedDetail.ingestion_job_count ?? 0} / {selectedDetail.sbom_count}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
                  <div className="text-[#6B6558]">Exposure Factor</div>
                  <div className="text-lg font-bold text-[#141414]">
                    {selectedDetail.composite_exposure_factor.toFixed(2)}
                  </div>
                </div>
                <div className="p-3 rounded-lg bg-[#F7F4EC] border border-[#E5E0D4]">
                  <div className="text-[#6B6558]">Max Contextual Risk</div>
                  <div className="text-lg font-bold text-[#B42318]">
                    {selectedDetail.max_risk_score !== null &&
                    selectedDetail.max_risk_score !== undefined
                      ? selectedDetail.max_risk_score.toFixed(2)
                      : 'N/A'}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="space-y-1.5">
                  <div>
                    <strong>Hostname / IP:</strong> {selectedDetail.hostname || '—'} /{' '}
                    {selectedDetail.ip_address || '—'}
                  </div>
                  <div>
                    <strong>Operating System:</strong>{' '}
                    {selectedDetail.operating_system || selectedDetail.operating_environment}
                  </div>
                  <div>
                    <strong>Owner / Business Unit:</strong> {selectedDetail.owner || '—'} (
                    {selectedDetail.owner_team || 'SecOps'}) •{' '}
                    {selectedDetail.business_unit || '—'}
                  </div>
                  <div>
                    <strong>Software Inventory:</strong>{' '}
                    {(selectedDetail.affected_software || [])
                      .filter((s) => s.trim().toLowerCase() !== 'unknown')
                      .join(', ') || 'None recorded'}
                  </div>
                </div>
                <div>
                  <div className="font-semibold mb-1.5">Recent Audit History</div>
                  {selectedDetail.recent_history.length === 0 ? (
                    <div className="text-[#6B6558]">No recent audit events.</div>
                  ) : (
                    <ul className="space-y-1 max-h-32 overflow-y-auto">
                      {selectedDetail.recent_history.map((ev) => (
                        <li key={ev.id} className="font-mono-code text-[11px] text-[#524C40]">
                          {new Date(ev.timestamp * 1000).toLocaleString()} — {ev.action}
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <div className="flex justify-end">
                <Link
                  href={`/findings?asset_id=${encodeURIComponent(selectedDetail.asset_id)}`}
                  className="px-4 py-2 rounded-lg bg-[#111111] text-[#F7F4EC] text-xs font-semibold flex items-center gap-1.5 hover:bg-[#282828]"
                >
                  <span>View Asset Findings</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </Link>
              </div>
            </>
          )}
        </div>
      )}
    </div>
    </Shell>
  );
}
