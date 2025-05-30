package org.cts.commonauth.config;

public class Constants {
    public final static String EMAIL_REGEX = "^[A-Za-z0-9+_.-]+@(.+)$";
    public final static String PASSWORD_REGEX = "^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%^&+=])(?=\\S+$).{8,}$";
    public final static String KEY_ALGORITHM_RSA = "RSA";
}
