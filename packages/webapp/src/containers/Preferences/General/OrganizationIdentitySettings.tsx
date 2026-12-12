import {
  Button,
  Callout,
  Checkbox,
  HTMLSelect,
  InputGroup,
} from '@blueprintjs/core';
import { useState } from 'react';
import { rawRequest, type components } from '@bigcapital/sdk-ts';
import { useApiFetcher } from '@/hooks/useRequest';
import { useAuthOrganizationId } from '@/hooks/state/authentication';
import { useAbilityContext } from '@/hooks/utils';
import styled from 'styled-components';

type Settings = components['schemas']['IdentitySettingsResponse'];
type Service = {
  id: number;
  name: string;
  role: string;
  active: boolean;
  binding?: { provider: string; subject: string };
};
type Member = {
  id: number;
  email: string;
  managedByProvider: string;
  suspensionReason?: string;
};
const endpoint = '/api/organization/identity';
const local = ['password', 'google', 'passkey'];
function roleLabel(name: string) {
  if (name === 'role.staff.name') return 'Staff';
  if (name === 'role.admin.name') return 'Administrator';
  return name;
}
export function OrganizationIdentitySettings() {
  const ability = useAbilityContext(),
    org = useAuthOrganizationId();
  return ability.can('manage', 'all') ? <Editor key={org} /> : null;
}
function Editor() {
  const api = useApiFetcher({ enableCamelCaseTransform: true });
  const [settings, set] = useState<Settings>();
  const [accounts, services] = useState<Service[]>([]);
  const [managed, members] = useState<Member[]>([]);
  const [busy, loading] = useState(false);
  const [message, notify] = useState('');
  const [name, setName] = useState(''),
    [provider, setProvider] = useState(''),
    [subject, setSubject] = useState('');
  const [role, setRole] = useState(0),
    [secret, show] = useState('');
  const [dirty, change] = useState(false);
  async function run(fn: () => Promise<void>) {
    loading(true);
    notify('');
    show('');
    try {
      await fn();
    } catch (e) {
      notify(
        (e as { data?: { message?: string } }).data?.message?.toString() ||
          'Could not update settings. Sign in as the workspace owner and retry.',
      );
    } finally {
      loading(false);
    }
  }
  async function reload() {
    const [s, a, m] = await Promise.all([
      rawRequest<Settings>(api, 'GET', endpoint),
      rawRequest<Service[]>(api, 'GET', endpoint + '/services'),
      rawRequest<Member[]>(api, 'GET', endpoint + '/managed'),
    ]);
    set(s);
    services(a);
    members(m);
    change(false);
  }
  const action = (path: string, body?: Record<string, unknown>) =>
    run(async () => {
      const result = await rawRequest<{ key?: string }>(
        api,
        'POST',
        endpoint + path,
        body || {},
      );
      if (result?.key) show(result.key);
      if (body) {
        setName('');
        setSubject('');
      }
      await reload();
    });
  if (!settings)
    return (
      <Panel>
        <h3>Organization authentication</h3>
        <p>
          Workspace owners can restrict sign-in methods, map groups and manage
          service accounts.
        </p>
        <Button loading={busy} onClick={() => run(reload)}>
          Manage authentication
        </Button>
        {message && <Callout>{message}</Callout>}
      </Panel>
    );
  const {
    revision,
    mode,
    allowedProviders,
    requireLocalMfa,
    rules,
    roles,
    methods,
    machines,
  } = settings;
  const providers = methods.filter((id) => !local.includes(id));
  const update = (data: Partial<Settings>) => {
    set({ ...settings, ...data });
    change(true);
  };
  const roleChoices = roles.map((r) => ({
    value: r.id,
    label: roleLabel(r.name),
  }));
  return (
    <Panel>
      <fieldset disabled={busy}>
        <h3>Organization authentication</h3>
        <p>
          Leave all methods unchecked to allow every enabled sign-in method.
          Selecting a method restricts access, including for owners.
        </p>
        {methods.map((id) => (
          <Checkbox
            key={id}
            checked={allowedProviders.includes(id)}
            onChange={() =>
              update({
                allowedProviders: allowedProviders.includes(id)
                  ? allowedProviders.filter((p) => p !== id)
                  : [...allowedProviders, id],
              })
            }
          >
            {id}
          </Checkbox>
        ))}
        <Checkbox
          checked={requireLocalMfa}
          onChange={() => update({ requireLocalMfa: !requireLocalMfa })}
        >
          Require Bigcapital MFA even when the provider reports MFA
        </Checkbox>
        <h4>Membership rules</h4>
        <HTMLSelect
          value={mode}
          onChange={(e) => update({ mode: e.target.value as Settings['mode'] })}
          options={[
            { value: 'manual', label: 'Manual membership' },
            { value: 'provision', label: 'Provision on first match' },
            {
              value: 'synchronize',
              label: 'Synchronize roles and suspend on group loss',
            },
          ]}
        />
        {mode !== 'manual' && (
          <>
            <p>First matching group wins. Manual roles stay unchanged.</p>
            {rules.map((rule, index) => {
              const patch = (part: Partial<typeof rule>) =>
                update({
                  rules: rules.map((r, i) =>
                    i === index ? { ...r, ...part } : r,
                  ),
                });
              return (
                <div className="line" key={index}>
                  <HTMLSelect
                    aria-label="Provider"
                    value={rule.provider}
                    options={providers}
                    onChange={(e) => patch({ provider: e.target.value })}
                  />
                  <InputGroup
                    value={rule.value}
                    placeholder="Group"
                    onChange={(e) => patch({ value: e.target.value })}
                  />
                  <HTMLSelect
                    aria-label="Role"
                    value={rule.roleId}
                    options={roleChoices}
                    onChange={(e) => patch({ roleId: Number(e.target.value) })}
                  />
                  <Button
                    icon="arrow-up"
                    aria-label="Move up"
                    disabled={!index}
                    onClick={() => {
                      const next = [...rules];
                      next.splice(index, 1);
                      next.splice(index - 1, 0, rule);
                      update({ rules: next });
                    }}
                  />
                  <Button
                    icon="cross"
                    aria-label="Remove"
                    onClick={() =>
                      update({ rules: rules.filter((_, i) => i !== index) })
                    }
                  />
                </div>
              );
            })}
            <Button
              disabled={!providers.length || !roles.length}
              onClick={() =>
                update({
                  rules: [
                    ...rules,
                    { provider: providers[0], value: '', roleId: roles[0].id },
                  ],
                })
              }
            >
              Add rule
            </Button>
          </>
        )}
        <div className="line">
          <Button
            intent="primary"
            disabled={!dirty}
            onClick={() =>
              run(async () => {
                set(
                  await rawRequest<Settings>(api, 'PUT', endpoint, {
                    revision,
                    mode,
                    allowedProviders,
                    requireLocalMfa,
                    rules,
                  }),
                );
                change(false);
                notify('Saved.');
              })
            }
          >
            Save policy
          </Button>
          <Button onClick={() => run(reload)}>Reload</Button>
        </div>
        {managed.length > 0 && <h4>Managed members</h4>}
        {managed.map((m) => (
          <div key={m.id} className="line">
            {m.email} · {m.managedByProvider}{' '}
            {m.suspensionReason && ' · Suspended by ' + m.suspensionReason}
            <Button
              disabled={dirty}
              onClick={() =>
                action(
                  '/managed/' +
                    m.id +
                    '/' +
                    (m.suspensionReason === 'manual' ? 'resume' : 'suspend'),
                )
              }
            >
              {m.suspensionReason === 'manual' ? 'Allow sync' : 'Suspend'}
            </Button>
            <Button
              disabled={dirty || !!m.suspensionReason}
              onClick={() => action('/managed/' + m.id + '/manual')}
            >
              Switch to manual
            </Button>
          </div>
        ))}
        <h3>Service accounts</h3>
        {accounts.map((s) => (
          <div className="line" key={s.id}>
            <strong>{s.name}</strong> {roleLabel(s.role)}{' '}
            {s.binding && s.binding.provider + ' / ' + s.binding.subject}
            {['key', s.active ? 'disable' : 'enable', 'archive'].map((a) => (
              <Button
                key={a}
                disabled={dirty || (a === 'key' && !s.active)}
                onClick={() => {
                  if (
                    (a === 'archive' || a === 'disable') &&
                    !window.confirm(
                      'Revoke all keys and ' + a + ' ' + s.name + '?',
                    )
                  )
                    return;
                  action('/services/' + s.id + '/' + a);
                }}
              >
                {a === 'key' ? 'Generate key' : a}
              </Button>
            ))}
          </div>
        ))}
        {secret && (
          <Callout intent="warning">
            Copy this key now. It will only appear once.
            <InputGroup readOnly value={secret} />
            <Button onClick={() => show('')}>Dismiss</Button>
          </Callout>
        )}
        <div className="line">
          <InputGroup
            placeholder="Service account name"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
          <HTMLSelect
            aria-label="Service role"
            value={role}
            options={[
              { value: 0, label: 'Choose role' },
              ...settings.serviceRoles.map((r) => ({
                value: r.id,
                label: roleLabel(r.name),
              })),
            ]}
            onChange={(e) => setRole(Number(e.target.value))}
          />
          <HTMLSelect
            aria-label="JWT issuer"
            value={provider}
            options={[{ value: '', label: 'API key only' }, ...machines]}
            onChange={(e) => setProvider(e.target.value)}
          />
          {provider && (
            <InputGroup
              placeholder="JWT subject"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
            />
          )}
          <Button
            disabled={
              dirty || !name.trim() || !role || (!!provider && !subject)
            }
            onClick={() =>
              action('/services', {
                name,
                roleId: role,
                ...(provider ? { provider, subject } : {}),
              })
            }
          >
            Create service account
          </Button>
        </div>
        {message && <Callout>{message}</Callout>}
      </fieldset>
    </Panel>
  );
}
const Panel = styled.section`
  margin-top: 28px;
  max-width: 860px;
  fieldset {
    padding: 0;
    border: 0;
    min-width: 0;
  }
  h3,
  h4 {
    margin: 20px 0 12px;
  }
  .line {
    display: flex;
    align-items: center;
    gap: 8px;
    flex-wrap: wrap;
    margin: 12px 0;
  }
`;
