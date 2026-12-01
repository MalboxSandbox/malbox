import {
	getIdentifyConfig,
	getIdentifyStatus,
	getIdentifyStock,
	listIdentifySources,
	listIdentifyTypes
} from '#lib/api/identify.ts';
import type { PageLoad } from './$types';

export const load: PageLoad = async ({ fetch, depends }) => {
	depends('malbox:identify');
	const [status, sources, config, stock, types] = await Promise.all([
		getIdentifyStatus(fetch),
		listIdentifySources(fetch),
		getIdentifyConfig(fetch),
		getIdentifyStock(fetch),
		listIdentifyTypes(fetch)
	]);
	return { status, sources, config: config.config, configEtag: config.etag, stock, types };
};
