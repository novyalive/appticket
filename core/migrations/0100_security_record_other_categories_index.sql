-- The entries that are not of security by category and time, to find the few of a category among all the
-- others and to remove those past their own, shorter retention time. None is there yet: making it reads
-- the record once, apart from the migration before, so that whoever reads the record goes on meanwhile.
CREATE INDEX security_record_other_categories ON security_record (category, at DESC, id DESC)
    WHERE category <> 'security';
