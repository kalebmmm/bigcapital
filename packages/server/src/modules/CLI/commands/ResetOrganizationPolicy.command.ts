import { Command, Option } from 'nest-commander';
import { Injectable } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { BaseCommand } from './BaseCommand';
import { resetPolicy } from '../../Auth/organization/resetPolicy';
@Injectable()
@Command({
  name: 'auth:reset-organization-policy',
  description: 'Restore default sign-in methods for one workspace.',
})
export class ResetOrganizationPolicy extends BaseCommand {
  constructor(config: ConfigService) {
    super(config);
  }
  @Option({ flags: '--organization <id>', required: true }) parse(
    value: string,
  ) {
    return value;
  }
  async run(_: string[], options: { organization: string }) {
    const db = this.initSystemKnex();
    try {
      const tenant = await db('tenants')
        .where({ organizationId: options.organization })
        .first();
      if (!tenant || tenant.organizationId !== options.organization)
        throw Error('Unknown organization');
      await resetPolicy(db, tenant.id);
      this.success(
        'Restored default sign-in methods for ' + tenant.organizationId,
      );
    } finally {
      await db.destroy();
    }
  }
}
