import { ApiProperty } from '@nestjs/swagger';
import { IsString, IsNotEmpty, MaxLength } from 'class-validator';

export class OidcCallbackDto {
  @ApiProperty({ description: 'Authorization response query string' })
  @IsString()
  @IsNotEmpty()
  @MaxLength(16384)
  query: string;
}
