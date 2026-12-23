/* The Review page: the staged list and the safety-net apply. The kit renders it; this only loads it. */
(function () { PK.pending.refresh().then(function () { PK.review.render(); }); })();
