import {
  ExecutionContext,
  Injectable,
  SetMetadata,
  UnauthorizedException,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { AuthGuard } from '@nestjs/passport';
import { ClsService } from 'nestjs-cls';
import { ExtractJwt } from 'passport-jwt';
import { OidcApiService } from '../commands/OidcApi.service';
import { IS_PUBLIC_ROUTE } from '../Auth.constants';

export const PublicRoute = () => SetMetadata(IS_PUBLIC_ROUTE, true);

@Injectable()
export class JwtAuthGuard extends AuthGuard('jwt') {
  constructor(
    private reflector: Reflector,
    private readonly cls: ClsService,
    private readonly oidcApi: OidcApiService,
  ) {
    super();
  }

  canActivate(context: ExecutionContext) {
    const isPublic = this.reflector.getAllAndOverride<boolean>(
      IS_PUBLIC_ROUTE,
      [context.getHandler(), context.getClass()],
    );
    if (isPublic) {
      return true;
    }
    const request = context.switchToHttp().getRequest();
    const token = ExtractJwt.fromAuthHeaderAsBearerToken()(request);
    if (this.oidcApi.handles(token)) {
      return this.oidcApi
        .authenticate(token, request.headers['organization-id'])
        .catch(() => {
          throw new UnauthorizedException();
        })
        .then(
          ({ userId, scopedOrganizationId, provider, machine, trustedMfa }) => {
            this.cls.set('userId', userId);
            this.cls.set('authProvider', provider);
            this.cls.set('machine', machine);
            this.cls.set('trustedMfa', trustedMfa);
            this.cls.set('organizationId', scopedOrganizationId);
            request.user = {
              sub: String(userId),
              scopedOrganizationId,
              provider,
              machine,
              trustedMfa,
            };
            return true;
          },
        );
    }
    return super.canActivate(context);
  }
}
