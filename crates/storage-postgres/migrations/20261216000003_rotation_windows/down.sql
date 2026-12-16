DO $$ BEGIN
 IF EXISTS (SELECT FROM security_rotation_continuations) THEN
 RAISE EXCEPTION 'cannot drop accepted security rotation windows';
 END IF;
END $$;
DROP TABLE security_rotation_continuations;
