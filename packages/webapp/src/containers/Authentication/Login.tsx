import { Intent, Spinner } from '@blueprintjs/core';
import { FormikHelpers } from 'formik';
import React, { useEffect, useReducer, useRef } from 'react';
import intl from 'react-intl-universal';
import { useHistory, useLocation } from 'react-router-dom';
import { AuthInsiderCard } from './_components';
import { LoginCredentialsStep } from './login/LoginCredentialsStep';
import { LoginFooterLinks } from './login/LoginFooterLinks';
import { loginReducer, initialLoginState } from './login/loginReducer';
import { MfaFlow } from './login/MfaFlow';
import { normalizeSigninResponse } from './login/normalize';
import { transformLoginErrorsToToasts, LoginValues } from './utils';
import type { AuthSigninResponse } from '@bigcapital/sdk-ts';
import type { ApiError } from 'openapi-typescript-fetch';
import { AppToaster as Toaster } from '@/components';
import { AuthInsider } from '@/containers/Authentication/AuthInsider';
import { useApplyAuthLogin, useAuthLogin, useOidcLogin } from '@/hooks/query';

/**
 * Login page: credentials, then an optional MFA challenge.
 */
export function Login() {
  const { mutateAsync: loginMutate } = useAuthLogin();
  const applyAuthLogin = useApplyAuthLogin();
  const [state, dispatch] = useReducer(loginReducer, initialLoginState);

  const history = useHistory();
  const location = useLocation();

  const { mutateAsync: completeOidc, isPending } = useOidcLogin();
  const handled = useRef(false);

  // The provider returns to this page. Remove the single-use code from
  // browser history before exchanging it through the same-origin API.
  useEffect(() => {
    const params = new URLSearchParams(location.search);
    const error = params.get('error');

    const oidc = params.get('state')?.startsWith('oidc.') || error === 'oidc';
    if ((!error && !oidc) || handled.current) return;
    handled.current = true;
    history.replace('/auth/login');

    if (oidc) {
      completeOidc(location.search)
        .then((data) => {
          if ((data as { linked?: boolean }).linked) {
            window.location.replace('/preferences/security');
            return;
          }
          const outcome = normalizeSigninResponse(data);
          if (outcome.kind === 'mfa') {
            dispatch({
              type: 'challenge-received',
              challenge: { ...outcome.challenge, rememberMe: false },
            });
          } else {
            applyAuthLogin(data, false);
            dispatch({ type: 'signin-complete' });
          }
        })
        .catch(() =>
          Toaster.show({
            message: intl.get('oidc_auth_failed'),
            intent: Intent.DANGER,
          }),
        );
      return;
    }

    Toaster.show({
      message: intl.get('google_auth_failed'),
      intent: Intent.DANGER,
    });
  }, [history, location.search, completeOidc, applyAuthLogin]);

  const handleSubmit = (
    values: LoginValues,
    { setSubmitting }: FormikHelpers<LoginValues>,
  ) => {
    loginMutate({
      email: values.crediential,
      password: values.password,
      rememberMe: values.keepLoggedIn,
    })
      .then((data: AuthSigninResponse) => {
        const outcome = normalizeSigninResponse(data);

        if (outcome.kind === 'mfa') {
          dispatch({
            type: 'challenge-received',
            challenge: {
              ...outcome.challenge,
              rememberMe: values.keepLoggedIn,
            },
          });
        } else {
          // `useAuthLogin` already stored the complete sign-in response.
          dispatch({ type: 'signin-complete' });
        }
      })
      .catch((response: ApiError) => {
        const toastMessages = transformLoginErrorsToToasts(response.data);

        toastMessages.forEach((toastMessage) => {
          Toaster.show(toastMessage);
        });
        setSubmitting(false);
      });
  };

  const handleMfaComplete = (data: AuthSigninResponse) => {
    const rememberMe =
      state.status === 'mfa' ? state.challenge.rememberMe : false;

    applyAuthLogin(data, rememberMe);
    dispatch({ type: 'signin-complete' });
  };

  const handlePasskeySuccess = (data: AuthSigninResponse) => {
    applyAuthLogin(data, false);
    dispatch({ type: 'signin-complete' });
  };

  const handleRestart = () => dispatch({ type: 'restart' });

  if (isPending) return <Spinner />;

  return (
    <AuthInsider>
      <AuthInsiderCard>
        {state.status === 'credentials' && (
          <LoginCredentialsStep
            onSubmit={handleSubmit}
            onPasskeySuccess={handlePasskeySuccess}
          />
        )}
        {state.status === 'mfa' && (
          <MfaFlow
            challenge={state.challenge}
            onComplete={handleMfaComplete}
            onRestart={handleRestart}
          />
        )}
      </AuthInsiderCard>

      {state.status === 'credentials' && <LoginFooterLinks />}
    </AuthInsider>
  );
}
