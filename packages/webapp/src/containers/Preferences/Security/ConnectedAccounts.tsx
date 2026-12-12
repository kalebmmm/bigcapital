import { useState } from 'react';
import { Button, Callout } from '@blueprintjs/core';
import { useQuery } from '@tanstack/react-query';
import { rawRequest } from '@bigcapital/sdk-ts';
import { useApiFetcher } from '@/hooks/useRequest';

type Connection = { id: string; name: string; linked: boolean };
export function ConnectedAccounts() {
  const api = useApiFetcher({ enableCamelCaseTransform: true });
  const path = '/api/auth/connections';
  const [error, setError] = useState(false);
  const [pending, setPending] = useState(false);
  const { data, refetch } = useQuery({
    queryKey: ['identity-connections'],
    queryFn: () => rawRequest<Connection[]>(api, 'GET', path),
  });
  if (!data?.length) return null;
  async function change(p: Connection) {
    setPending(true);
    setError(false);
    try {
      if (p.linked) {
        await rawRequest(api, 'DELETE', path + '/' + p.id);
        await refetch();
      } else {
        const result = await rawRequest<{ url: string }>(
          api,
          'POST',
          path + '/' + p.id,
          {},
        );
        window.location.assign(result.url);
      }
    } catch {
      setError(true);
    } finally {
      setPending(false);
    }
  }
  return (
    <section>
      <h3>Connected accounts</h3>
      <p>
        Sign in within the last ten minutes to change connections. Use another
        sign-in method before disconnecting a provider.
      </p>
      {data.map((p) => (
        <p key={p.id}>
          <Button disabled={pending} onClick={() => change(p)}>
            {p.linked ? 'Disconnect' : 'Connect'} {p.name}
          </Button>
        </p>
      ))}
      {error && (
        <Callout intent="warning">
          Could not update this connection. Sign in again and retry.
        </Callout>
      )}
    </section>
  );
}
