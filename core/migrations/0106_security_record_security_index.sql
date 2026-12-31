-- The entries of security by time, to find them among those of the work on tickets, which can be many more,
-- and to remove those past their own retention time. Making it reads the record once, apart from the
-- migration before, so that whoever reads the record goes on meanwhile.
CREATE INDEX security_record_security ON security_record (at DESC, id DESC)
    WHERE category = 'security';
