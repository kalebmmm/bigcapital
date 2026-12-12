import { ApiProperty } from '@nestjs/swagger';
import { Type } from 'class-transformer';
import {
  IsString,
  IsInt,
  Min,
  IsBoolean,
  MaxLength,
  IsArray,
  IsNotEmpty,
  IsIn,
  ArrayMaxSize,
  ValidateNested,
  ArrayUnique,
  IsOptional,
} from 'class-validator';
export class IdentityRoleRule {
  @ApiProperty() @IsString() @IsNotEmpty() @MaxLength(64) provider: string;
  @ApiProperty() @IsString() @IsNotEmpty() @MaxLength(255) value: string;
  @ApiProperty() @IsInt() @Min(1) roleId: number;
}
export class IdentitySettingsDto {
  @ApiProperty() @IsString() @MaxLength(36) revision: string;
  @ApiProperty({ type: [String] })
  @IsArray()
  @ArrayUnique()
  @IsString({ each: true })
  @ArrayMaxSize(100)
  allowedProviders: string[];
  @ApiProperty() @IsBoolean() requireLocalMfa: boolean;
  @ApiProperty({ enum: ['manual', 'provision', 'synchronize'] })
  @IsIn(['manual', 'provision', 'synchronize'])
  mode: 'manual' | 'provision' | 'synchronize';
  @ApiProperty({ type: [IdentityRoleRule] })
  @IsArray()
  @ArrayMaxSize(100)
  @ValidateNested({ each: true })
  @Type(() => IdentityRoleRule)
  rules: IdentityRoleRule[];
}
export class IdentityOption {
  @ApiProperty() id: number;
  @ApiProperty() name: string;
}
export class IdentitySettingsResponse extends IdentitySettingsDto {
  @ApiProperty({ type: [IdentityOption] }) roles: IdentityOption[];
  @ApiProperty({ type: [IdentityOption] }) serviceRoles: IdentityOption[];
  @ApiProperty({ type: [String] }) methods: string[];
  @ApiProperty({ type: [String] }) machines: string[];
}
export class ServiceAccountDto {
  @ApiProperty() @IsString() @MaxLength(100) @IsNotEmpty() name: string;
  @ApiProperty() @IsInt() @Min(1) roleId: number;
  @ApiProperty({ required: false })
  @IsOptional()
  @IsString()
  @MaxLength(64)
  provider?: string;
  @ApiProperty({ required: false })
  @IsOptional()
  @IsString()
  @MaxLength(255)
  subject?: string;
}
export interface LoginContext {
  provider: string;
  issuer?: string;
  subject?: string;
  groups?: string[];
  trustedMfa?: boolean;
  localMfa?: boolean;
  refresh?: string;
  authTime?: number;
  recoveryTenant?: number;
}
