# Create your views here.
import time
from urllib.parse import quote

from django.db.models import Q
from django.db.models.functions import Lower
from django.http import HttpResponse, HttpResponseRedirect
from django.utils import timezone
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from drf_yasg import openapi
from drf_yasg.utils import swagger_auto_schema
from loguru import logger
from rest_framework import status
from rest_framework.parsers import FormParser, MultiPartParser
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.authentication import JWTAuthentication
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenViewBase

from authentication.permissions import IsAdminUser
from authentication.saml import (
    PORTAL_ADMIN,
    callback_url_for,
    extract_identity,
    get_sp_metadata,
    init_saml_auth,
    resolve_portal,
    saml_available,
    user_allowed_in_portal,
)
from common.constants import LDAPConstants, RBACConstants
from common.utils import LDAP
from tenant.models import Company

from .models import User, UserPreferences
from .serializers import (
    CustomTokenRefreshSerializer,
    UserCreateSerializer,
    UserDetailSerializer,
    UserPreferencesSerializer,
)


class UserCreateAPIView(APIView):
    @swagger_auto_schema(
        operation_description="""Creates a new user in the system.

        This endpoint is typically used for creating admin users.
        The password will be hashed before storage.""",
        request_body=UserCreateSerializer,
        responses={
            201: openapi.Response(
                description="User created successfully",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "message": openapi.Schema(type=openapi.TYPE_STRING),
                        "user_id": openapi.Schema(type=openapi.TYPE_INTEGER),
                        "username": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={
                        "message": "User created successfully",
                        "user_id": 1,
                        "username": "john.doe",
                    },
                ),
            ),
            400: openapi.Response(
                description="Bad request - validation errors",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "username": openapi.Schema(
                            type=openapi.TYPE_ARRAY,
                            items=openapi.Items(type=openapi.TYPE_STRING),
                        ),
                        "password": openapi.Schema(
                            type=openapi.TYPE_ARRAY,
                            items=openapi.Items(type=openapi.TYPE_STRING),
                        ),
                    },
                    example={
                        "username": ["This field is required."],
                        "password": ["This field is required."],
                    },
                ),
            ),
        },
        tags=["Authentication"],
    )
    def post(self, request):
        start = time.time()
        serializer = UserCreateSerializer(data=request.data)
        if serializer.is_valid():
            user = serializer.save()
            logger.info(f"UserCreateAPIView.post took {time.time() - start} seconds")
            return Response(
                {
                    "message": "User created successfully",
                    "user_id": user.id,
                    "username": user.username,
                },
                status=status.HTTP_201_CREATED,
            )
        logger.info(f"UserCreateAPIView.post took {time.time() - start} seconds")
        return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)


class UserLoginAPIView(APIView):
    @swagger_auto_schema(
        operation_description="""Authenticates a user against LDAP (CUSTOMER_AD) and returns JWT tokens.

        The username field accepts either a username or email address.
        Authentication is performed against LDAP, and only active, non-deleted users can login.
        Username matching is case-insensitive.""",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "username": openapi.Schema(
                    type=openapi.TYPE_STRING,
                    description="Username or email address",
                    default="john.doe",
                ),
                "password": openapi.Schema(
                    type=openapi.TYPE_STRING,
                    description="User password",
                    default="password123",
                ),
            },
            required=["username", "password"],
            example={"username": "john.doe", "password": "password123"},
        ),
        responses={
            200: openapi.Response(
                description="Authentication successful",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "refresh": openapi.Schema(type=openapi.TYPE_STRING),
                        "access": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={
                        "refresh": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9...",
                        "access": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9...",
                    },
                ),
            ),
            400: openapi.Response(
                description="Bad request - missing credentials or invalid credentials",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "Please provide both username and password"},
                ),
            ),
            404: openapi.Response(
                description="User not found",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "User does not exist"},
                ),
            ),
            503: openapi.Response(
                description="Service unavailable",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "An error occurred: <error_details>"},
                ),
            ),
        },
        tags=["Authentication"],
    )
    def post(self, request):
        start = time.time()
        username = request.data.get("username")
        password = request.data.get("password")
        # /Validate input
        if not username or not password:
            logger.info(f"UserLoginAPIView.post took {time.time() - start} seconds")
            return Response(
                {"error": "Please provide both username and password"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        flag = LDAP._check_ldap(
            username,
            password,
            base_dn=LDAPConstants.CUSTOMER_BASE_DN,
            ldap_server=LDAPConstants.CUSTOMER_LDAP_SERVERS[0],
            ldap_port=LDAPConstants.LDAP_PORT,
            bind_domain=LDAPConstants.CUSTOMER_BIND_DOMAIN,
        )
        if not flag:
            return Response(
                {"error": "Invalid password or username"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            user = User.objects.filter(
                Q(username__iexact=username) | Q(email__iexact=username),
                is_active=True,
                is_deleted=False,
            ).first()
            if user is None:
                return Response(
                    {"error": "User does not exist"}, status=status.HTTP_404_NOT_FOUND
                )
            if user.is_admin:
                if not user.check_password(password):
                    logger.info(
                        f"UserLoginAPIView.post took {time.time() - start} seconds"
                    )
                    return Response(
                        {"error": "Invalid password or username"},
                        status=status.HTTP_400_BAD_REQUEST,
                    )

            user.last_login = timezone.now()
            user.save(update_fields=["last_login"])
            refresh = RefreshToken.for_user(user)
            logger.info(f"UserLoginAPIView.post took {time.time() - start} seconds")
            return Response(
                {
                    "refresh": str(refresh),
                    "access": str(refresh.access_token),
                },
                status=status.HTTP_200_OK,
            )

        except Exception as e:
            logger.error(f"An error occurred UserLoginAPIView.post: {str(e)}")
            return Response(
                {"error": f"An error occurred: {str(e)}"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )


class UserDetailsAPIView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_description="""Retrieves the authenticated user's details including permissions and integrated tools.

        Returns user profile information, permissions (for tenant users), and integrated tools (for tenant users).
        For admin users, permissions and integrated_tools arrays will be empty.""",
        responses={
            200: openapi.Response(
                description="User details retrieved successfully",
                schema=UserDetailSerializer,
            ),
            401: openapi.Response(
                description="Authentication credentials were not provided or invalid",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "detail": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={"detail": "Authentication credentials were not provided."},
                ),
            ),
            503: openapi.Response(
                description="Service unavailable",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "error": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={"error": "An error occurred: <error_details>"},
                ),
            ),
        },
        tags=["Authentication"],
    )
    def get(self, request):
        """
        Retrieves the user details.

        Returns a JSON response with the following data on success:
        - message: string
        - user: object (User details)

        Returns HTTP 200 status code on success, or HTTP 500 for any other server error.
        """
        start = time.time()
        try:
            user = request.user
            serializer = UserDetailSerializer(user, context={"request": request})
            logger.info(f"UserDetailsAPIView.get took {time.time() - start} seconds")
            return Response(
                {
                    "user": serializer.data,
                },
                status=status.HTTP_200_OK,
            )

        except Exception as e:
            logger.error(f"An error occurred UserDetailsAPIView.get: {str(e)}")
            return Response(
                {"error": f"An error occurred: {str(e)}"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )


class UserLogoutAPIView(APIView):
    @swagger_auto_schema(
        operation_description="""Logs out a user by blacklisting the provided refresh token.

        This prevents the refresh token from being used to generate new access tokens.
        Note: The current access token remains valid until it expires.""",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "refresh": openapi.Schema(
                    type=openapi.TYPE_STRING,
                    description="JWT refresh token to blacklist",
                ),
            },
            required=["refresh"],
        ),
        responses={
            200: openapi.Response(
                description="Successfully logged out",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "message": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={"message": "Successfully logged out"},
                ),
            ),
            400: openapi.Response(
                description="Missing refresh token",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "error": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={"error": "Please provide a refresh token"},
                ),
            ),
        },
        tags=["Authentication"],
    )
    def post(self, request):
        start = time.time()
        refresh_token = request.data.get("refresh")

        # Validate input
        if not refresh_token:
            logger.info(f"UserLogoutAPIView.post took {time.time() - start} seconds")
            return Response(
                {"error": "Please provide a refresh token"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            # Blacklist the refresh token
            token = RefreshToken(refresh_token)
            token.blacklist()

            logger.info(f"UserLogoutAPIView.post took {time.time() - start} seconds")
            return Response(
                {"message": "Successfully logged out"},
                status=status.HTTP_200_OK,
            )

        except Exception as e:
            logger.error(f"An error occurred in UserLogoutAPIView.post: {str(e)}")
            return Response(
                {"message": "Successfully logged out"},
                status=status.HTTP_200_OK,
            )


class CompanyProfilePictureUpdateAPIView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAdminUser]
    parser_classes = (MultiPartParser, FormParser)

    @swagger_auto_schema(
        operation_description="""Updates the company profile picture and/or company name.

        Only admin users can update company profiles.
        To remove the profile picture, send profile_picture as null or empty string.
        At least one of company_name or profile_picture must be provided.""",
        manual_parameters=[
            openapi.Parameter(
                "company_id",
                openapi.IN_PATH,
                description="ID of the company to update",
                type=openapi.TYPE_INTEGER,
                required=True,
            ),
            openapi.Parameter(
                "company_name",
                openapi.IN_FORM,
                description="New company name",
                type=openapi.TYPE_STRING,
                required=False,
            ),
            openapi.Parameter(
                "profile_picture",
                openapi.IN_FORM,
                description="Company profile picture image file (or null to remove)",
                type=openapi.TYPE_FILE,
                required=False,
            ),
        ],
        responses={
            200: openapi.Response(
                description="Company updated successfully",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "message": openapi.Schema(type=openapi.TYPE_STRING),
                        "profile_picture": openapi.Schema(
                            type=openapi.TYPE_STRING, nullable=True
                        ),
                    },
                    example={
                        "message": "Company 'ACME Corp' updated successfully.",
                        "profile_picture": "http://example.com/media/companies/profile.jpg",
                    },
                ),
            ),
            400: openapi.Response(
                description="Bad request - missing required fields",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "error": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={
                        "error": "At least one of 'company_name' or 'profile_picture' must be provided."
                    },
                ),
            ),
            401: openapi.Response(
                description="Authentication credentials were not provided",
            ),
            403: openapi.Response(
                description="User is not an admin",
            ),
            404: openapi.Response(
                description="Company not found",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "error": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={"error": "Company not found."},
                ),
            ),
        },
        tags=["Company Management"],
    )
    def patch(self, request, company_id):
        try:
            company = Company.objects.get(id=company_id)
        except Company.DoesNotExist:
            return Response(
                {"error": "Company not found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        company_name = request.data.get("company_name")
        profile_picture = request.FILES.get("profile_picture")

        has_profile_picture_null = "profile_picture" in request.data and request.data[
            "profile_picture"
        ] in [None, "", "null"]

        if not company_name and not profile_picture and not has_profile_picture_null:
            return Response(
                {
                    "error": "At least one of 'company_name' or 'profile_picture' must be provided."
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        if company_name:
            company.company_name = company_name

        if profile_picture:
            company.profile_picture = profile_picture
        elif has_profile_picture_null:
            company.profile_picture = None

        company.save()

        return Response(
            {
                "message": f"Company '{company.company_name}' updated successfully.",
                "profile_picture": request.build_absolute_uri(
                    company.profile_picture.url
                )
                if company.profile_picture
                else None,
            },
            status=status.HTTP_200_OK,
        )


class LDAPUsersAPIView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAdminUser]

    @swagger_auto_schema(
        operation_description="""Fetches all users from LDAP directory (CUSTOMER_AD or ADMIN_AD).

        Only admin users can access this endpoint.
        The ad_flag parameter determines which Active Directory to query.""",
        manual_parameters=[
            openapi.Parameter(
                "ad_flag",
                openapi.IN_QUERY,
                description="Active Directory to query. Options: CUSTOMER (default) or ADMIN",
                type=openapi.TYPE_STRING,
                enum=["CUSTOMER", "ADMIN"],
                default="CUSTOMER",
                required=False,
            ),
        ],
        responses={
            200: openapi.Response(
                description="LDAP users retrieved successfully",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "data": openapi.Schema(
                            type=openapi.TYPE_ARRAY,
                            items=openapi.Items(
                                type=openapi.TYPE_OBJECT,
                                properties={
                                    "username": openapi.Schema(
                                        type=openapi.TYPE_STRING
                                    ),
                                    "name": openapi.Schema(type=openapi.TYPE_STRING),
                                    "email": openapi.Schema(type=openapi.TYPE_STRING),
                                    "department": openapi.Schema(
                                        type=openapi.TYPE_STRING
                                    ),
                                },
                            ),
                        ),
                    },
                    example={
                        "data": [
                            {
                                "username": "john.doe",
                                "name": "John Doe",
                                "email": "john.doe@example.com",
                                "department": "IT Security",
                            },
                            {
                                "username": "jane.smith",
                                "name": "Jane Smith",
                                "email": "jane.smith@example.com",
                                "department": "Operations",
                            },
                        ]
                    },
                ),
            ),
            400: openapi.Response(
                description="Invalid ad_flag value",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "Invalid ad_flag value."},
                ),
            ),
            401: openapi.Response(
                description="Authentication credentials were not provided",
            ),
            403: openapi.Response(
                description="User is not an admin",
            ),
            404: openapi.Response(
                description="No users found",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"message": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"message": "No users found"},
                ),
            ),
        },
        tags=["LDAP Management"],
    )
    def get(self, request):
        # Get ad_flag query parameter and validate it's provided
        ad_flag = request.query_params.get("ad_flag", "CUSTOMER")

        if not ad_flag:
            return Response(
                {"error": "Required ad_flag parameter is missing"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Convert to uppercase for comparison
        ad_flag = ad_flag.upper()

        # Determine which LDAP configuration to use
        if ad_flag == "CUSTOMER":
            base_dn = LDAPConstants.CUSTOMER_BASE_DN
            ldap_servers = LDAPConstants.CUSTOMER_LDAP_SERVERS
            bind_domain = LDAPConstants.CUSTOMER_BIND_DOMAIN
        elif ad_flag == "ADMIN":
            base_dn = LDAPConstants.ADMIN_BASE_DN
            ldap_servers = LDAPConstants.ADMIN_LDAP_SERVERS
            bind_domain = LDAPConstants.ADMIN_BIND_DOMAIN
        else:
            return Response(
                {"error": "Invalid ad_flag value."}, status=status.HTTP_400_BAD_REQUEST
            )

        # base_dn = LDAPConstants.CUSTOMER_BASE_DN
        # ldap_servers = LDAPConstants.CUSTOMER_LDAP_SERVERS
        # bind_domain = LDAPConstants.CUSTOMER_BIND_DOMAIN

        data = LDAP.fetch_all_ldap_users(
            base_dn=base_dn,
            ldap_server=ldap_servers[0],
            ldap_port=LDAPConstants.LDAP_PORT,
            bind_user=LDAPConstants.LDAP_BIND_USER,
            bind_domain=bind_domain,
            bind_password=LDAPConstants.LDAP_BIND_PASSWORD,
        )

        if not data:
            return Response(
                {"message": "No users found"}, status=status.HTTP_404_NOT_FOUND
            )
        return Response({"data": data}, status=status.HTTP_200_OK)


class LDAPGroupListView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAdminUser]

    @swagger_auto_schema(
        operation_description="""Fetches all groups from LDAP directory.

        Only admin users can access this endpoint.
        Returns a list of all LDAP group names from the specified Active Directory.""",
        manual_parameters=[
            openapi.Parameter(
                "ad_flag",
                openapi.IN_QUERY,
                description="Active Directory to query. Options: CUSTOMER (default) or ADMIN",
                type=openapi.TYPE_STRING,
                enum=["CUSTOMER", "ADMIN"],
                default="CUSTOMER",
                required=False,
            ),
        ],
        responses={
            200: openapi.Response(
                description="LDAP groups retrieved successfully",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "groups": openapi.Schema(
                            type=openapi.TYPE_ARRAY,
                            items=openapi.Items(type=openapi.TYPE_STRING),
                        ),
                    },
                    example={
                        "groups": [
                            "CSOC_SOAR_ADMIN",
                            "CSOC_SOAR_SR_SECURITY_ANALYST",
                            "CSOC_SOAR_ANALYST",
                            "Security_Team",
                            "Operations_Team",
                        ]
                    },
                ),
            ),
            400: openapi.Response(
                description="Invalid or missing ad_flag parameter",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "Invalid ad_flag value."},
                ),
            ),
            401: openapi.Response(
                description="Authentication credentials were not provided",
            ),
            403: openapi.Response(
                description="User is not an admin",
            ),
            500: openapi.Response(
                description="Internal server error",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "<error_details>"},
                ),
            ),
        },
        tags=["LDAP Management"],
    )
    def get(self, request):
        try:
            # Get ad_flag query parameter and validate it's provided
            ad_flag = request.query_params.get("ad_flag", "CUSTOMER")

            if not ad_flag:
                return Response(
                    {"error": "Required ad_flag parameter is missing"},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            # Convert to uppercase for comparison
            ad_flag = ad_flag.upper()

            # Determine which LDAP configuration to use based on ad_flag
            if ad_flag == "CUSTOMER":
                base_dn = LDAPConstants.CUSTOMER_BASE_DN
                ldap_servers = LDAPConstants.CUSTOMER_LDAP_SERVERS
                bind_domain = LDAPConstants.CUSTOMER_BIND_DOMAIN
            elif ad_flag == "ADMIN":
                base_dn = LDAPConstants.ADMIN_BASE_DN
                ldap_servers = LDAPConstants.ADMIN_LDAP_SERVERS
                bind_domain = LDAPConstants.ADMIN_BIND_DOMAIN
            else:
                return Response(
                    {"error": "Invalid ad_flag value."},
                    status=status.HTTP_400_BAD_REQUEST,
                )
            # base_dn = LDAPConstants.CUSTOMER_BASE_DN
            # ldap_servers = LDAPConstants.CUSTOMER_LDAP_SERVERS
            # bind_domain = LDAPConstants.CUSTOMER_BIND_DOMAIN
            groups = LDAP.fetch_all_groups(
                base_dn=base_dn,
                ldap_server=ldap_servers[0],
                ldap_port=LDAPConstants.LDAP_PORT,
                bind_user=LDAPConstants.LDAP_BIND_USER,
                bind_domain=bind_domain,
                bind_password=LDAPConstants.LDAP_BIND_PASSWORD,
            )

            return Response({"groups": groups}, status=status.HTTP_200_OK)
        except Exception as e:
            return Response(
                {"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )


class LDAPGroupUsersView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAdminUser]

    @swagger_auto_schema(
        operation_description="""Fetches users belonging to a specific LDAP group.

        Only admin users can access this endpoint.
        Returns only users who are NOT already assigned to any tenant.
        This is useful for bulk user assignment to tenants.""",
        manual_parameters=[
            openapi.Parameter(
                "group_name",
                openapi.IN_PATH,
                description="Name of the LDAP group",
                type=openapi.TYPE_STRING,
                required=True,
            ),
            openapi.Parameter(
                "ad_flag",
                openapi.IN_QUERY,
                description="Active Directory to query. Options: CUSTOMER (default) or ADMIN",
                type=openapi.TYPE_STRING,
                enum=["CUSTOMER", "ADMIN"],
                default="CUSTOMER",
                required=False,
            ),
        ],
        responses={
            200: openapi.Response(
                description="Group users retrieved successfully",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "group": openapi.Schema(type=openapi.TYPE_STRING),
                        "users": openapi.Schema(
                            type=openapi.TYPE_ARRAY,
                            items=openapi.Items(
                                type=openapi.TYPE_OBJECT,
                                properties={
                                    "username": openapi.Schema(
                                        type=openapi.TYPE_STRING
                                    ),
                                    "name": openapi.Schema(type=openapi.TYPE_STRING),
                                    "email": openapi.Schema(type=openapi.TYPE_STRING),
                                    "department": openapi.Schema(
                                        type=openapi.TYPE_STRING
                                    ),
                                },
                            ),
                        ),
                    },
                    example={
                        "group": "Security_Team",
                        "users": [
                            {
                                "username": "john.doe",
                                "name": "John Doe",
                                "email": "john.doe@example.com",
                                "department": "IT Security",
                            }
                        ],
                    },
                ),
            ),
            400: openapi.Response(
                description="Invalid ad_flag or all users already assigned",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={
                        "error": "All users of this group are already assigned to some tenants."
                    },
                ),
            ),
            401: openapi.Response(
                description="Authentication credentials were not provided",
            ),
            403: openapi.Response(
                description="User is not an admin",
            ),
            500: openapi.Response(
                description="Internal server error",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "<error_details>"},
                ),
            ),
        },
        tags=["LDAP Management"],
    )
    def get(self, request, group_name):
        try:
            # Get ad_flag query parameter and validate it's provided
            ad_flag = request.query_params.get("ad_flag", "CUSTOMER")

            if not ad_flag:
                return Response(
                    {"error": "Required ad_flag parameter is missing"},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            # Convert to uppercase for comparison
            ad_flag = ad_flag.upper()

            # Determine which LDAP configuration to use based on ad_flag
            if ad_flag == "CUSTOMER":
                base_dn = LDAPConstants.CUSTOMER_BASE_DN
                ldap_servers = LDAPConstants.CUSTOMER_LDAP_SERVERS
                bind_domain = LDAPConstants.CUSTOMER_BIND_DOMAIN
            elif ad_flag == "ADMIN":
                base_dn = LDAPConstants.ADMIN_BASE_DN
                ldap_servers = LDAPConstants.ADMIN_LDAP_SERVERS
                bind_domain = LDAPConstants.ADMIN_BIND_DOMAIN
            else:
                return Response(
                    {"error": "Invalid ad_flag value"},
                    status=status.HTTP_400_BAD_REQUEST,
                )

            # base_dn = LDAPConstants.CUSTOMER_BASE_DN
            # ldap_servers = LDAPConstants.CUSTOMER_LDAP_SERVERS
            # bind_domain = LDAPConstants.CUSTOMER_BIND_DOMAIN
            ldap_users = LDAP.fetch_users_in_group(
                group_name=group_name,
                base_dn=base_dn,
                ldap_server=ldap_servers[0],
                ldap_port=LDAPConstants.LDAP_PORT,
                bind_user=LDAPConstants.LDAP_BIND_USER,
                bind_domain=bind_domain,
                bind_password=LDAPConstants.LDAP_BIND_PASSWORD,
            )

            ldap_usernames = {user["username"].lower() for user in ldap_users}
            existing_usernames = set(
                User.objects.annotate(lower_username=Lower("username"))
                .filter(lower_username__in=ldap_usernames)
                .values_list("lower_username", flat=True)
            )
            new_users = [
                user
                for user in ldap_users
                if user["username"].lower() not in existing_usernames
            ]
            if not new_users:
                return Response(
                    {
                        "error": "All users of this group are already assigned to some tenants."
                    },
                    status=status.HTTP_400_BAD_REQUEST,
                )
            return Response(
                {"group": group_name, "users": new_users}, status=status.HTTP_200_OK
            )
        except Exception as e:
            return Response(
                {"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR
            )


class AdminLoginAPIView(APIView):
    @swagger_auto_schema(
        operation_description="""Authenticates an admin user against ADMIN_AD and creates/updates admin user based on LDAP group membership.

        **Admin Groups & Privilege Levels:**
        - CSOC_SOAR_ADMIN (super_admin) - Highest privilege
        - CSOC_SOAR_SR_SECURITY_ANALYST (admin) - Medium privilege
        - CSOC_SOAR_ANALYST (read_only) - Lowest privilege

        **Group Hierarchy:** SUPER_ADMIN > ADMIN > READ_ONLY

        If a user belongs to multiple admin groups, the highest privilege level is assigned.

        **First-time Login:**
        For first-time admin login, the user is automatically created based on LDAP group membership.

        **Important:** Authentication is always done against LDAP - no passwords are stored in the database.""",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "username": openapi.Schema(
                    type=openapi.TYPE_STRING,
                    description="Admin username from ADMIN_AD",
                    default="admin.user",
                ),
                "password": openapi.Schema(
                    type=openapi.TYPE_STRING,
                    description="Admin password",
                    default="AdminPassword123",
                ),
            },
            required=["username", "password"],
            example={"username": "admin.user", "password": "AdminPassword123"},
        ),
        responses={
            200: openapi.Response(
                description="Admin authentication successful",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "refresh": openapi.Schema(
                            type=openapi.TYPE_STRING, description="JWT Refresh Token"
                        ),
                        "access": openapi.Schema(
                            type=openapi.TYPE_STRING, description="JWT Access Token"
                        ),
                    },
                    example={
                        "refresh": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJ0b2tlbl90eXBlIjoicmVmcmVzaCIsImV4cCI6MTc2MjA2NzYyNywiaWF0IjoxNzYxOTgxMjI3LCJqdGkiOiJhZjA5MTA1OTY1YmM0ZmUzYWIwZDUyNDU4YmY4MzVhNiIsInVzZXJfaWQiOjY5OX0.abc123...",
                        "access": "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJ0b2tlbl90eXBlIjoiYWNjZXNzIiwiZXhwIjoxNzYxOTgxMjI3LCJpYXQiOjE3NjE4OTQ4MjcsImp0aSI6ImFmMDkxMDU5NjViYzRmZTNhYjBkNTI0NThiZjgzNWE2IiwidXNlcl9pZCI6Njk5fQ.def456...",
                    },
                ),
            ),
            400: openapi.Response(
                description="Missing credentials",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "Please provide both username and password"},
                ),
            ),
            401: openapi.Response(
                description="Invalid LDAP credentials",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "Invalid LDAP credentials"},
                ),
            ),
            403: openapi.Response(
                description="User not in valid admin groups",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "User is not a member of any valid admin groups"},
                ),
            ),
            500: openapi.Response(
                description="Internal server error",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={"error": openapi.Schema(type=openapi.TYPE_STRING)},
                    example={"error": "An error occurred: <error_details>"},
                ),
            ),
        },
        tags=["Authentication"],
    )
    def post(self, request):
        start = time.time()
        username = request.data.get("username")
        password = request.data.get("password")

        # Validate input
        if not username or not password:
            logger.info(f"AdminLoginAPIView.post took {time.time() - start} seconds")
            return Response(
                {"error": "Please provide both username and password"},
                status=status.HTTP_400_BAD_REQUEST,
            )

        try:
            # Always authenticate against ADMIN_AD first
            ldap_auth_success = LDAP._check_ldap(
                username,
                password,
                base_dn=LDAPConstants.ADMIN_BASE_DN,
                ldap_server=LDAPConstants.ADMIN_LDAP_SERVERS[0],
                ldap_port=LDAPConstants.LDAP_PORT,
                bind_domain=LDAPConstants.ADMIN_BIND_DOMAIN,
            )

            if not ldap_auth_success:
                return Response(
                    {"error": "Invalid LDAP credentials"},
                    status=status.HTTP_401_UNAUTHORIZED,
                )

            # Check if user exists in database
            existing_user = User.objects.filter(
                username__iexact=username, is_active=True, is_deleted=False
            ).first()

            # If user doesn't exist, this is first-time login - create user
            if not existing_user:
                # Get user's LDAP groups
                user_groups = LDAP.fetch_user_groups(
                    username=username,
                    base_dn=LDAPConstants.ADMIN_BASE_DN,
                    ldap_server=LDAPConstants.ADMIN_LDAP_SERVERS[0],
                    ldap_port=LDAPConstants.LDAP_PORT,
                    bind_user=LDAPConstants.LDAP_BIND_USER,
                    bind_domain=LDAPConstants.ADMIN_BIND_DOMAIN,
                    bind_password=LDAPConstants.LDAP_BIND_PASSWORD,
                )

                # Check for valid admin groups
                valid_groups = [
                    RBACConstants.SUPER_ADMIN_GROUP,
                    RBACConstants.ADMIN_GROUP,
                    RBACConstants.READ_ONLY_USER_GROUP,
                ]

                user_valid_groups = [
                    group for group in user_groups if group in valid_groups
                ]

                # Check if user is in at least one valid group
                if not user_valid_groups:
                    return Response(
                        {"error": "User is not a member of any valid admin groups"},
                        status=status.HTTP_403_FORBIDDEN,
                    )

                # If user belongs to multiple groups, assign highest privileges
                # Group hierarchy: SUPER_ADMIN > ADMIN > READ_ONLY
                is_super_admin = False
                is_admin = False
                is_read_only = False
                assigned_role = None

                # Check for highest privilege first (Super Admin)
                if RBACConstants.SUPER_ADMIN_GROUP in user_valid_groups:
                    is_super_admin = True
                    assigned_role = RBACConstants.SUPER_ADMIN_GROUP
                # Then check for Admin privilege
                elif RBACConstants.ADMIN_GROUP in user_valid_groups:
                    is_admin = True
                    assigned_role = RBACConstants.ADMIN_GROUP
                # Finally assign Read Only if that's the only role
                elif RBACConstants.READ_ONLY_USER_GROUP in user_valid_groups:
                    is_read_only = True
                    assigned_role = RBACConstants.READ_ONLY_USER_GROUP

                # Create new admin user without storing password
                user = User.objects.create(
                    username=username,
                    name=username,  # You might want to get display name from LDAP
                    is_super_admin=is_super_admin,
                    is_admin=is_admin,
                    is_read_only=is_read_only,
                    is_active=True,
                    is_deleted=False,
                    # No password stored - authentication is always done via LDAP
                )

                logger.info(
                    f"Created new admin user: {username} with role: {assigned_role}"
                )

            else:
                # User exists, LDAP authentication already succeeded above
                # No need to check stored password as we rely entirely on LDAP
                user = existing_user

            # Update last login
            user.last_login = timezone.now()
            user.save(update_fields=["last_login"])

            # Generate JWT tokens
            refresh = RefreshToken.for_user(user)

            logger.info(f"AdminLoginAPIView.post took {time.time() - start} seconds")
            return Response(
                {
                    "refresh": str(refresh),
                    "access": str(refresh.access_token),
                },
                status=status.HTTP_200_OK,
            )

        except Exception as e:
            logger.error(f"An error occurred in AdminLoginAPIView.post: {str(e)}")
            return Response(
                {"error": f"An error occurred: {str(e)}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )


class CustomTokenRefreshView(TokenViewBase):
    serializer_class = CustomTokenRefreshSerializer


class UserPreferencesGetAPIView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_description="""Retrieves the authenticated user's localStorage data.

        Returns the user's stored preferences/localStorage data that can be synced across browsers.
        If no preferences exist, returns an empty data object.""",
        responses={
            200: openapi.Response(
                description="User preferences retrieved successfully",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "data": openapi.Schema(
                            type=openapi.TYPE_OBJECT,
                            description="User's localStorage data as JSON object",
                        ),
                        "updated_at": openapi.Schema(
                            type=openapi.TYPE_STRING,
                            format="date-time",
                            description="Last update timestamp",
                        ),
                    },
                    example={
                        "data": {
                            "theme": "dark",
                            "language": "en",
                            "dashboardLayout": "grid",
                        },
                        "updated_at": "2025-11-11T11:45:00Z",
                    },
                ),
            ),
            401: openapi.Response(
                description="Authentication credentials were not provided or invalid",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "detail": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={"detail": "Authentication credentials were not provided."},
                ),
            ),
        },
        tags=["User Preferences"],
    )
    def get(self, request):
        start = time.time()
        try:
            preferences, created = UserPreferences.objects.get_or_create(
                user=request.user
            )
            serializer = UserPreferencesSerializer(preferences)
            logger.info(
                f"UserPreferencesGetAPIView.get took {time.time() - start} seconds"
            )
            return Response(serializer.data, status=status.HTTP_200_OK)
        except Exception as e:
            logger.error(
                f"An error occurred in UserPreferencesGetAPIView.get: {str(e)}"
            )
            return Response(
                {"error": f"An error occurred: {str(e)}"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )


class UserPreferencesSaveAPIView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_description="""Saves or updates the authenticated user's localStorage data.

        This endpoint allows the frontend to sync localStorage data to the backend.
        The data field should contain a JSON object with all localStorage key-value pairs.""",
        request_body=openapi.Schema(
            type=openapi.TYPE_OBJECT,
            properties={
                "data": openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    description="JSON object containing localStorage key-value pairs",
                    example={
                        "theme": "dark",
                        "language": "en",
                        "dashboardLayout": "grid",
                        "notifications": "enabled",
                    },
                ),
            },
            required=["data"],
        ),
        responses={
            200: openapi.Response(
                description="User preferences saved successfully",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "data": openapi.Schema(type=openapi.TYPE_OBJECT),
                        "updated_at": openapi.Schema(
                            type=openapi.TYPE_STRING, format="date-time"
                        ),
                    },
                ),
            ),
            400: openapi.Response(
                description="Bad request - validation errors",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "error": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={"error": "Invalid data format"},
                ),
            ),
            401: openapi.Response(
                description="Authentication credentials were not provided or invalid",
            ),
        },
        tags=["User Preferences"],
    )
    def post(self, request):
        start = time.time()
        try:
            preferences, created = UserPreferences.objects.get_or_create(
                user=request.user
            )
            serializer = UserPreferencesSerializer(
                preferences, data=request.data, partial=True
            )

            if serializer.is_valid():
                serializer.save()
                logger.info(
                    f"UserPreferencesSaveAPIView.post took {time.time() - start} seconds"
                )
                return Response(serializer.data, status=status.HTTP_200_OK)

            logger.info(
                f"UserPreferencesSaveAPIView.post took {time.time() - start} seconds"
            )
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        except Exception as e:
            logger.error(
                f"An error occurred in UserPreferencesSaveAPIView.post: {str(e)}"
            )
            return Response(
                {"error": f"An error occurred: {str(e)}"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )


class UserPreferencesClearAPIView(APIView):
    authentication_classes = [JWTAuthentication]
    permission_classes = [IsAuthenticated]

    @swagger_auto_schema(
        operation_description="""Clears all stored localStorage data for the authenticated user.

        This will reset the user's preferences to an empty state.
        Useful for logout or reset scenarios.""",
        responses={
            200: openapi.Response(
                description="User preferences cleared successfully",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "message": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={"message": "Preferences cleared successfully"},
                ),
            ),
            401: openapi.Response(
                description="Authentication credentials were not provided or invalid",
            ),
            404: openapi.Response(
                description="No preferences found for user",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "message": openapi.Schema(type=openapi.TYPE_STRING),
                    },
                    example={"message": "No preferences found"},
                ),
            ),
        },
        tags=["User Preferences"],
    )
    def delete(self, request):
        start = time.time()
        try:
            preferences = UserPreferences.objects.get(user=request.user)
            preferences.data = {}
            preferences.save()
            logger.info(
                f"UserPreferencesClearAPIView.delete took {time.time() - start} seconds"
            )
            return Response(
                {"message": "Preferences cleared successfully"},
                status=status.HTTP_200_OK,
            )
        except UserPreferences.DoesNotExist:
            logger.info(
                f"UserPreferencesClearAPIView.delete took {time.time() - start} seconds"
            )
            return Response(
                {"message": "No preferences found"}, status=status.HTTP_404_NOT_FOUND
            )
        except Exception as e:
            logger.error(
                f"An error occurred in UserPreferencesClearAPIView.delete: {str(e)}"
            )
            return Response(
                {"error": f"An error occurred: {str(e)}"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )


class SAMLConfigAPIView(APIView):
    """Tells the frontend whether to render the 'Login with SSO' button."""

    authentication_classes = []
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        operation_description="Reports whether SAML SSO is enabled on this deployment.",
        responses={
            200: openapi.Response(
                description="SSO availability",
                schema=openapi.Schema(
                    type=openapi.TYPE_OBJECT,
                    properties={
                        "saml_enabled": openapi.Schema(type=openapi.TYPE_BOOLEAN)
                    },
                    example={"saml_enabled": True},
                ),
            )
        },
        tags=["Authentication"],
    )
    def get(self, request):
        return Response({"saml_enabled": saml_available()}, status=status.HTTP_200_OK)


class SAMLMetadataAPIView(APIView):
    """
    Serves this Service Provider's metadata XML.

    Shared with the IdP operator (the du team) so they can configure the
    Service Provider entry on FortiAuthenticator. Contains our public
    certificate only - the private key never leaves this deployment.
    """

    authentication_classes = []
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        operation_description="Returns the SP metadata XML for IdP configuration.",
        responses={
            200: "SP metadata XML",
            503: "SAML is not enabled on this deployment",
        },
        tags=["Authentication"],
    )
    def get(self, request):
        if not saml_available():
            return Response(
                {"error": "SAML is not enabled on this deployment"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        try:
            metadata = get_sp_metadata()
        except Exception as e:
            logger.error(f"SAMLMetadataAPIView.get failed to build metadata: {e}")
            return Response(
                {"error": "Unable to generate SP metadata"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
        return HttpResponse(metadata, content_type="text/xml")


class SAMLLoginAPIView(APIView):
    """
    Starts the SP-initiated flow by redirecting the browser to the IdP.

    The frontend must reach this with a full page navigation, not an XHR: the
    response is a 302 to FortiAuthenticator and the browser has to follow it.
    """

    authentication_classes = []
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        operation_description="Redirects the browser to the IdP to authenticate.",
        responses={
            302: "Redirect to the Identity Provider",
            503: "SAML is not enabled on this deployment",
        },
        tags=["Authentication"],
    )
    def get(self, request):
        # Which portal the user started from. Travels to the IdP and back in
        # RelayState so the ACS can return them to the right origin.
        portal = resolve_portal(request.GET.get("portal"))

        if not saml_available():
            # The browser arrives here by top-level navigation, so a JSON body
            # would leave the user staring at raw text with no way back. Send
            # them to the portal's callback instead, where the frontend renders
            # a real error. Only possible if a callback is configured; without
            # one there is nowhere safe to send them.
            if callback_url_for(portal):
                return _saml_error_redirect("sso_unavailable", portal)
            return Response(
                {"error": "SAML is not enabled on this deployment"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        try:
            auth = init_saml_auth(request)
            return HttpResponseRedirect(auth.login(return_to=portal))
        except Exception as e:
            logger.error(f"SAMLLoginAPIView.get failed to build AuthnRequest: {e}")
            return _saml_error_redirect("sso_unavailable", portal)


def _provision_admin_from_ldap(username: str):
    """
    Create an admin portal account on first SSO login, from the user's AD groups.

    AdminLoginAPIView does this when an administrator first signs in with a
    password. Without the same step on the SSO path, an administrator who is
    in the correct AD group but has never used the password form would be
    refused - the account simply would not exist yet.

    The groups are read from LDAP rather than from the assertion, so the IdP
    needs no extra attribute configured, and the role hierarchy is the same
    one the password path applies.

    Returns the new user, or None when the user is in no group that grants
    portal access - in which case the caller reports user_not_provisioned,
    exactly as before.
    """
    try:
        user_groups = LDAP.fetch_user_groups(
            username=username,
            base_dn=LDAPConstants.ADMIN_BASE_DN,
            ldap_server=LDAPConstants.ADMIN_LDAP_SERVERS[0],
            ldap_port=LDAPConstants.LDAP_PORT,
            bind_user=LDAPConstants.LDAP_BIND_USER,
            bind_domain=LDAPConstants.ADMIN_BIND_DOMAIN,
            bind_password=LDAPConstants.LDAP_BIND_PASSWORD,
        )
    except Exception as e:
        # A directory that cannot be reached must not grant access, so this
        # is logged and treated as "no account", never as "allow".
        logger.error(
            f"_provision_admin_from_ldap could not read groups for "
            f"'{username}': {e}"
        )
        return None

    user_groups = user_groups or []

    # Highest privilege wins, the same precedence AdminLoginAPIView applies.
    if RBACConstants.SUPER_ADMIN_GROUP in user_groups:
        flags = {"is_super_admin": True}
        assigned_role = RBACConstants.SUPER_ADMIN_GROUP
    elif RBACConstants.ADMIN_GROUP in user_groups:
        flags = {"is_admin": True}
        assigned_role = RBACConstants.ADMIN_GROUP
    elif RBACConstants.READ_ONLY_USER_GROUP in user_groups:
        flags = {"is_read_only": True}
        assigned_role = RBACConstants.READ_ONLY_USER_GROUP
    else:
        logger.warning(
            f"_provision_admin_from_ldap '{username}' authenticated at the IdP "
            f"but is in no portal group; groups seen: {user_groups}"
        )
        return None

    user = User.objects.create(
        username=username,
        name=username,
        is_active=True,
        is_deleted=False,
        **flags,
    )
    logger.info(
        f"_provision_admin_from_ldap created admin user '{username}' on first "
        f"SSO login with role: {assigned_role}"
    )
    return user


def _saml_error_redirect(code: str, portal: str) -> HttpResponseRedirect:
    """
    Send the browser back to the originating portal with an error code.

    Errors travel in the URL fragment for the same reason tokens do: fragments
    are not sent to the server, so they stay out of access logs and Referer
    headers on the frontend's own subsequent requests.
    """
    base = callback_url_for(portal) or "/"
    return HttpResponseRedirect(f"{base}#error={quote(code)}")


@method_decorator(csrf_exempt, name="dispatch")
class SAMLAcsAPIView(APIView):
    """
    Assertion Consumer Service.

    Receives the IdP's assertion, validates it, matches an existing portal
    user and issues the same SimpleJWT pair as the password login.

    CSRF exemption is required: this POST originates at FortiAuthenticator,
    so no CSRF token from this origin can accompany it. Authenticity comes
    from the assertion's XML signature instead, which is the stronger check.

    No auto-provisioning. The user must already exist and be active, exactly
    as on the LDAP password path - a successful IdP authentication is not by
    itself authorisation to use the portal.
    """

    authentication_classes = []
    permission_classes = [AllowAny]

    @swagger_auto_schema(
        operation_description=(
            "Consumes a SAML assertion from the IdP and redirects to the "
            "frontend with a JWT pair in the URL fragment."
        ),
        responses={
            302: "Redirect to the frontend callback",
            503: "SAML is not enabled on this deployment",
        },
        tags=["Authentication"],
    )
    def post(self, request):
        start = time.time()
        if not saml_available():
            return Response(
                {"error": "SAML is not enabled on this deployment"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )

        # RelayState comes back through the browser and is untrusted, so it is
        # resolved to a known portal key rather than used directly.
        portal = resolve_portal(request.POST.get("RelayState"))

        try:
            auth = init_saml_auth(request)
            auth.process_response()
        except Exception as e:
            logger.error(f"SAMLAcsAPIView.post failed to process response: {e}")
            return _saml_error_redirect("invalid_assertion", portal)

        errors = auth.get_errors()
        if errors:
            # get_last_error_reason() carries the signature/condition detail;
            # it is logged but never returned to the browser.
            logger.error(
                f"SAMLAcsAPIView.post assertion rejected: {errors} "
                f"reason={auth.get_last_error_reason()}"
            )
            return _saml_error_redirect("invalid_assertion", portal)

        if not auth.is_authenticated():
            logger.warning("SAMLAcsAPIView.post assertion was not authenticated")
            return _saml_error_redirect("not_authenticated", portal)

        try:
            identity = extract_identity(auth)
        except Exception as e:
            logger.error(f"SAMLAcsAPIView.post failed to read attributes: {e}")
            return _saml_error_redirect("invalid_assertion", portal)

        username = identity.get("username")
        if not username:
            logger.error(
                "SAMLAcsAPIView.post assertion carried no username; "
                f"attributes present: {identity.get('attribute_names')}"
            )
            return _saml_error_redirect("missing_username", portal)

        try:
            # Each portal is looked up the way its password endpoint looks
            # users up: AdminLoginAPIView matches on username alone, while
            # UserLoginAPIView also accepts the email address. Widening the
            # admin match to email would let an assertion whose username
            # happened to equal another user's email sign in as that user;
            # narrowing the tenant match would refuse tenants whose portal
            # record is found by email today.
            if portal == PORTAL_ADMIN:
                lookup = Q(username__iexact=username)
            else:
                lookup = Q(username__iexact=username) | Q(email__iexact=username)

            user = User.objects.filter(
                lookup,
                is_active=True,
                is_deleted=False,
            ).first()

            if user is None and portal == PORTAL_ADMIN:
                # First SSO login for an admin who has never used the password
                # form. AdminLoginAPIView creates the account from the user's
                # AD groups on first login; without the same step here, an
                # administrator in the correct group would be refused by SSO
                # purely because they had not signed in with a password first.
                # The groups are read from LDAP rather than from the assertion,
                # so this needs nothing from the IdP and reuses the same lookup
                # and the same role hierarchy as the password path.
                user = _provision_admin_from_ldap(username)

            if user is None:
                # The IdP authenticated them, but they have no portal account
                # and no group that would grant one. An onboarding task, not a
                # configuration fault - the frontend reports these two cases
                # differently.
                logger.warning(
                    f"SAMLAcsAPIView.post no active portal user for '{username}'"
                )
                return _saml_error_redirect("user_not_provisioned", portal)

            # Restore the portal boundary that the two password endpoints get
            # from binding against different AD trees. Checked before any
            # token is minted: a user refused here receives nothing.
            if not user_allowed_in_portal(user, portal):
                logger.warning(
                    f"SAMLAcsAPIView.post user '{user.username}' is not permitted "
                    f"in the '{portal}' portal"
                )
                return _saml_error_redirect("wrong_portal", portal)

            user.last_login = timezone.now()
            user.save(update_fields=["last_login"])

            refresh = RefreshToken.for_user(user)
            logger.info(
                f"SAMLAcsAPIView.post signed in '{user.username}' via SSO to the "
                f"'{portal}' portal in {time.time() - start} seconds"
            )

            # Tokens travel in the fragment so they never reach server logs
            # or Referer headers. The frontend reads them, stores them the way
            # the password login does, and strips the fragment immediately.
            base = callback_url_for(portal)
            return HttpResponseRedirect(
                f"{base}#access={quote(str(refresh.access_token))}"
                f"&refresh={quote(str(refresh))}"
            )

        except Exception as e:
            logger.error(f"An error occurred SAMLAcsAPIView.post: {str(e)}")
            return _saml_error_redirect("server_error", portal)
