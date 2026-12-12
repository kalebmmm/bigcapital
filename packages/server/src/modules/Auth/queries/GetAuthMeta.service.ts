import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { IAuthGetMetaPOJO } from '../Auth.interfaces';

@Injectable()
export class GetAuthMetaService {
  constructor(private readonly configService: ConfigService) {}
  /**
   * Retrieves the authentication meta for SPA.
   * @returns {Promise<IAuthGetMetaPOJO>}
   */
  public async getAuthMeta(): Promise<IAuthGetMetaPOJO> {
    return {
      oidcProviders: (
        this.configService.get<
          import('@/common/config/identity').IdentityConfig
        >('identity')?.oidcProviders ?? []
      ).map(({ id, name }) => ({ id, name })),
      signupDisabled: this.configService.get('signupRestrictions.disabled'),
      googleEnabled: this.configService.get<boolean>('google.enabled') ?? false,
    };
  }
}
