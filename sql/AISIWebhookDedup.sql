-- Copyright (c) 2026 AISI Dev Co. Licensed under the MIT License.

-- Development databases only, because the customization package's Sql item creates this table on publish.

IF OBJECT_ID('dbo.AISIWebhookDedup') IS NULL
BEGIN
    CREATE TABLE [dbo].[AISIWebhookDedup] (
        [CompanyID]              INT              NOT NULL DEFAULT 0,
        [WebHookID]              UNIQUEIDENTIFIER NOT NULL,
        [KeyHash]                CHAR(64)         NOT NULL,
        [KeySource]              CHAR(1)          NOT NULL,
        [DeduplicationKey]       NVARCHAR(256)    NULL,
        [Status]                 CHAR(1)          NOT NULL DEFAULT 'R',
        [ClaimToken]             UNIQUEIDENTIFIER NOT NULL,
        [ClaimedOn]              DATETIME         NOT NULL,
        [ExpiresOn]              DATETIME         NOT NULL,
        [LastSeenOn]             DATETIME         NOT NULL,
        [DuplicateCount]         INT              NOT NULL DEFAULT 0,
        [RetryID]                INT              NULL,
        [Tstamp]                 TIMESTAMP        NOT NULL,
        [CreatedByID]            UNIQUEIDENTIFIER NOT NULL,
        [CreatedByScreenID]      CHAR(8)          NOT NULL,
        [CreatedDateTime]        DATETIME         NOT NULL,
        [LastModifiedByID]       UNIQUEIDENTIFIER NOT NULL,
        [LastModifiedByScreenID] CHAR(8)          NOT NULL,
        [LastModifiedDateTime]   DATETIME         NOT NULL,

        CONSTRAINT [AISIWebhookDedup_PK] PRIMARY KEY CLUSTERED ([CompanyID], [WebHookID], [KeyHash])
    );

    CREATE INDEX [AISIWebhookDedup_ExpiresOn] ON [dbo].[AISIWebhookDedup] ([CompanyID], [ExpiresOn]);
END
