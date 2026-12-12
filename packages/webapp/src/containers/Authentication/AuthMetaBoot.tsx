import { Spinner } from '@blueprintjs/core';
import { createContext, ReactNode, useContext } from 'react';
import styled from 'styled-components';
import { useAuthMetadata } from '@/hooks/query';

type Provider = { id: string; name: string };
export interface AuthMetaBootState {
  oidcProviders?: Provider[];
  isAuthMetaLoading: boolean;
  signupDisabled?: boolean;
  googleEnabled?: boolean;
}

export interface AuthMetaBootProviderProps {
  children?: ReactNode;
}

const AuthMetaBootContext = createContext<AuthMetaBootState | undefined>(
  undefined,
);

/**
 * Boots the authentication page metadata.
 */
function AuthMetaBootProvider({
  children,
  ...props
}: AuthMetaBootProviderProps) {
  const { isLoading: isAuthMetaLoading, data: authMeta } = useAuthMetadata();

  // The API wire format is snake_case; accept both spellings so the flags keep
  // working if the SDK camelCase transform is enabled for this call.
  const authMetaValue = authMeta as
    | {
        signupDisabled?: boolean;
        signup_disabled?: boolean;
        googleEnabled?: boolean;
        google_enabled?: boolean;
        oidc_providers?: Provider[];
        oidcProviders?: Provider[];
      }
    | undefined;

  const state: AuthMetaBootState = {
    isAuthMetaLoading,
    oidcProviders:
      authMetaValue?.oidc_providers ?? authMetaValue?.oidcProviders ?? [],
    signupDisabled:
      authMetaValue?.signup_disabled ?? authMetaValue?.signupDisabled,
    googleEnabled:
      authMetaValue?.google_enabled ?? authMetaValue?.googleEnabled ?? false,
  };

  if (isAuthMetaLoading) {
    return (
      <SpinnerRoot>
        <Spinner size={30} />
      </SpinnerRoot>
    );
  }
  return (
    <AuthMetaBootContext.Provider value={state} {...props}>
      {children}
    </AuthMetaBootContext.Provider>
  );
}

const useAuthMetaBoot = (): AuthMetaBootState => {
  const context = useContext(AuthMetaBootContext);
  if (!context) {
    throw new Error(
      'useAuthMetaBoot must be used within an AuthMetaBootProvider.',
    );
  }
  return context;
};

export { AuthMetaBootContext, AuthMetaBootProvider, useAuthMetaBoot };

const SpinnerRoot = styled.div`
  margin-top: 5rem;
`;
