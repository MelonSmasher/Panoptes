const day = 86_400_000;

/** People hear of the end of a client secret so many days before, and once more when it's nearly there. The notifier has the same. */
export const [firstNotice, lastNotice] = [30, 7];

/** How many days a client secret still works, by its last one, such as 2027-12-24. It's less than 0 once that's over. */
export const daysLeft = (ends: string, now = Date.now()): number => Math.round((Date.parse(ends) - Math.floor(now / day) * day) / day);

/** Whether somebody should see to it by now. */
export const endsSoon = (ends: string, now = Date.now()): boolean => ends !== "" && daysLeft(ends, now) <= firstNotice;
