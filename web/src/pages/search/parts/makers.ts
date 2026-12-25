/** Whether a registered name, such as Cisco Systems, is that of a maker, such as Cisco. */
export const isMaker = (registered: string, maker: string): boolean => maker !== "" && `${registered} `.toLowerCase().startsWith(`${maker} `.toLowerCase());
