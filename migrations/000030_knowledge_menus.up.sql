-- e-Knowledge (documents and FAQ in ALIR_KNOWLEDGE_SERVICE): its master in Portal Master (Kategori Pengetahuan
-- pm.knowledgeCategory, global: a role keeps on it what it can do on Sumber Kalender, the other global master a module
-- registers) and the module's menu knowledge.content (Kelola Konten: write, submit, approve). No built-in role gets
-- knowledge.content (Admin holds the whole catalog); reading Pusat Bantuan needs no grant (every signed-in user).
-- The maker of a content item never approves it: the e-Knowledge service refuses that per item, so no Konflik Hak here
-- (a role may write some items and approve others').
INSERT INTO auth.role_grant (role_id, menu, actions)
SELECT g.role_id, 'pm.knowledgeCategory', g.actions FROM auth.role_grant g
WHERE g.menu = 'pm.calendarSource'
ON CONFLICT (role_id, menu) DO NOTHING;
