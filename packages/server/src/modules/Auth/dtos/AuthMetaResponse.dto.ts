import { ApiProperty } from '@nestjs/swagger';

export class PublicProvider {
  @ApiProperty() id: string;
  @ApiProperty() name: string;
}
export class AuthMetaResponseDto {
  @ApiProperty({ description: 'Whether signup is disabled' })
  signupDisabled: boolean;

  @ApiProperty({ description: 'Whether sign-in with Google is enabled' })
  googleEnabled: boolean;
  @ApiProperty({ type: [PublicProvider] }) oidcProviders: {
    id: string;
    name: string;
  }[];
}
